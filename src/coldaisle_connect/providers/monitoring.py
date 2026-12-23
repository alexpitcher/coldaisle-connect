"""Prometheus and Alertmanager: bounded queries, alerts, incidents and time-limited silences.

Settings: PROMETHEUS_URL, ALERTMANAGER_URL, MONITORING_HIDDEN_LABELS (comma separated), MCP_PORT (8010).
"""
import os
import time
from datetime import datetime, timedelta, timezone

from .base import NAME, Api, client, serve, spec
from ..refused import Refused

MAX_SERIES, MAX_POINTS, MAX_SILENCE_MINUTES, STALE_SECONDS = 100, 1000, 1440, 300
QUERY = {"type": "string", "minLength": 1, "maxLength": 1000}
MATCHER = {"type": "object", "additionalProperties": False, "required": ["name", "value"],
           "properties": {"name": {"type": "string", "pattern": "^[a-zA-Z_][a-zA-Z0-9_]{0,63}$"},
                          "value": {"type": "string", "minLength": 1, "maxLength": 200}}}
# A silence must name what it silences; a severity or job alone would mute unrelated alerts.
NARROWING = {"alertname", "instance", "service"}


def iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class Monitoring:
    def __init__(self, prometheus, alertmanager, hidden=(), clock=time.time):
        self.prometheus = Api(prometheus, "Prometheus")
        self.alertmanager = Api(alertmanager, "Alertmanager", ("GET", "POST", "DELETE"))
        self.hidden, self.clock = set(hidden), clock

    def tools(self):
        return [
            spec("query", "Instant PromQL query. Says when there is no data and how old samples are", ["query"], query=QUERY),
            spec("query_range", "PromQL over the last N minutes", ["query", "minutes"], query=QUERY,
                 minutes={"type": "integer", "minimum": 1, "maximum": 10080}),
            spec("targets", "Scrape targets: which are up, down or not reporting"),
            spec("alerts", "Active alerts, including silenced ones"),
            spec("incidents", "Active alerts grouped by the service or device they concern, oldest first"),
            spec("silences", "Silences that are pending or active"),
            spec("create_silence", "Mute specific alerts for a limited time. Needs alertname, instance or service",
                 ["matchers", "minutes", "reason"], "write",
                 matchers={"type": "array", "minItems": 1, "maxItems": 6, "items": MATCHER},
                 minutes={"type": "integer", "minimum": 1, "maximum": MAX_SILENCE_MINUTES},
                 reason={"type": "string", "minLength": 3, "maxLength": 200}),
            spec("expire_silence", "End one silence now", ["id"], "write", id=NAME),
        ]

    def labels(self, values):
        return {k: v for k, v in values.items() if k not in self.hidden}

    async def query(self, path, **params):
        data = (await self.prometheus.get(path, **params))["data"]
        series = data.get("result", [])
        if data.get("resultType") in {"scalar", "string"}:
            return {"state": "data", "value": series[1]}
        out = []
        for item in series[:MAX_SERIES]:
            entry = {"labels": self.labels(item.get("metric", {}))}
            points = item.get("values") or [item["value"]]
            if data["resultType"] == "vector":
                entry["value"], entry["age_seconds"] = points[0][1], max(0, round(self.clock() - points[0][0]))
            else:
                entry["points"] = points[-MAX_POINTS:]
                entry["age_seconds"] = max(0, round(self.clock() - points[-1][0]))
            entry["stale"] = entry["age_seconds"] > STALE_SECONDS
            out.append(entry)
        # No data is not the same as unhealthy: say which it is.
        return {"state": "data" if out else "no_data", "series": out, "truncated": len(series) > MAX_SERIES}

    async def active(self):
        return [{"labels": self.labels(a.get("labels", {})), "summary": a.get("annotations", {}).get("summary"),
                 "started": a.get("startsAt"), "state": a.get("status", {}).get("state"),
                 "silenced_by": a.get("status", {}).get("silencedBy", [])}
                for a in await self.alertmanager.get("/api/v2/alerts")]

    async def run(self, name, args):
        if name == "query":
            return await self.query("/api/v1/query", query=args["query"])
        if name == "query_range":
            end = self.clock()
            return await self.query("/api/v1/query_range", query=args["query"], start=end - args["minutes"] * 60,
                                    end=end, step=max(15, args["minutes"] * 60 // 300))
        if name == "targets":
            targets = (await self.prometheus.get("/api/v1/targets"))["data"]["activeTargets"]
            return [{"labels": self.labels(t.get("labels", {})), "health": t.get("health"),
                     "last_scrape": t.get("lastScrape"), "error": t.get("lastError") or None} for t in targets]
        if name == "alerts":
            return await self.active()
        if name == "incidents":
            groups = {}
            for alert in await self.active():
                labels = alert["labels"]
                key = labels.get("service") or labels.get("instance") or labels.get("alertname", "unknown")
                groups.setdefault(key, []).append(alert)
            return sorted(({"subject": key, "since": min(a["started"] or "" for a in alerts),
                            "alerts": sorted(alerts, key=lambda a: a["started"] or ""),
                            "all_silenced": all(a["silenced_by"] for a in alerts)}
                           for key, alerts in groups.items()), key=lambda i: i["since"])
        if name == "silences":
            return [s for s in await self.alertmanager.get("/api/v2/silences") if s["status"]["state"] != "expired"]
        if name == "create_silence":
            matchers = args["matchers"]
            if not NARROWING & {m["name"] for m in matchers}:
                raise Refused("a silence needs an alertname, instance or service matcher")
            start = datetime.fromtimestamp(self.clock(), timezone.utc)
            reply = await self.alertmanager.request("POST", "/api/v2/silences", json={
                "matchers": [{**m, "isRegex": False, "isEqual": True} for m in matchers],
                "startsAt": iso(start), "endsAt": iso(start + timedelta(minutes=args["minutes"])),
                "createdBy": "coldaisle-connect", "comment": args["reason"]})
            return {"id": reply["silenceID"], "ends_at": iso(start + timedelta(minutes=args["minutes"]))}
        if name == "expire_silence":
            await self.alertmanager.request("DELETE", f"/api/v2/silence/{args['id']}", raw=True)
            return {"id": args["id"], "expired": True}
        raise Refused("unknown tool")


if __name__ == "__main__":
    env = os.environ
    serve(Monitoring(client(env["PROMETHEUS_URL"]), client(env["ALERTMANAGER_URL"]),
                     filter(None, env.get("MONITORING_HIDDEN_LABELS", "").split(","))), 8010)
