"""Run only the jobs an operator has listed, on Jenkins or GitHub Actions.

Settings: CI_CATALOGUE (JSON), JENKINS_URL, JENKINS_USER, JENKINS_TOKEN, GITHUB_API_URL, GITHUB_TOKEN,
CI_STATE (file remembering request IDs), MCP_PORT (8011).

Catalogue: {"jobs": {"name": {"kind": "jenkins", "job": "folder/job", "parameters": {"ENV": ["staging"]}},
                     "other": {"kind": "github", "repository": "o/r", "workflow": "x.yml", "ref": "main"}}}
With "everything": true every Jenkins job can be run with any parameters, cancelled, enabled, disabled or
deleted. No script or pipeline definition can be supplied by a caller in either mode.
"""
import json
import os
from urllib.parse import quote

from .base import NAME, Api, catalogue, client, scrub, serve, spec
from ..refused import Refused


class Ci:
    def __init__(self, jobs, jenkins=None, github=None, state_path=None, everything=False):
        self.everything = bool(everything)
        self.jobs = jobs
        self.jenkins = jenkins and Api(jenkins, "Jenkins", ("GET", "POST"))
        self.github = github and Api(github, "GitHub", ("GET", "POST"))
        self.state_path = state_path
        self.requests = {}
        if state_path and os.path.exists(state_path):
            with open(state_path) as handle:
                self.requests = json.load(handle)

    def tools(self):
        job = ({"type": "string", "pattern": "^[A-Za-z0-9 _./-]{1,200}$"} if self.everything
               else {"enum": sorted(self.jobs)})
        extra = []
        if self.everything and self.jenkins:
            extra = [spec("set_job_enabled", "Enable or disable a Jenkins job", ["job", "enabled"], "write", job=job,
                          enabled={"type": "boolean"}),
                     spec("delete_job", "Delete a Jenkins job and its history", ["job"], "destructive", job=job)]
        run = {"type": "integer", "minimum": 1}
        return [
            *extra,
            spec("list_jobs", "Jobs that may be run, with their allowed parameters"),
            spec("job_runs", "Recent runs of a job", ["job"], job=job),
            spec("run_status", "State and result of one run", ["job", "run"], job=job, run=run),
            spec("run_log", "End of one run's log, with credentials removed", ["job", "run"], job=job, run=run),
            spec("trigger", "Start a listed job. Repeating a request_id never starts it twice",
                 ["job", "request_id"], "write", job=job, request_id=NAME,
                 parameters={"type": "object", "additionalProperties": {"type": "string", "maxLength": 200}}),
            spec("cancel", "Stop a running build of a job that allows it", ["job", "run"], "destructive", job=job, run=run),
        ]

    def remember(self, key, value):
        self.requests[key] = value
        if self.state_path:
            with open(self.state_path + ".new", "w") as handle:
                json.dump(self.requests, handle)
            os.replace(self.state_path + ".new", self.state_path)

    def parameters(self, job, given):
        if self.everything:
            return given
        allowed = job.get("parameters", {})
        for key, value in given.items():
            if key not in allowed or value not in allowed[key]:
                raise Refused(f"parameter {key!r} or its value is not allowed for this job")
        return given

    def job(self, label, parameters=()):
        if label in self.jobs:
            return self.jobs[label]
        if not (self.everything and self.jenkins) or ".." in label.split("/"):
            raise Refused("that job is not listed")
        return {"kind": "jenkins", "job": label, "cancel": True, "parameters": dict.fromkeys(parameters)}

    async def run(self, name, args):
        if name == "list_jobs":
            out = [{"job": key, "kind": j["kind"], "parameters": j.get("parameters", {}),
                    "can_cancel": j.get("cancel", False)} for key, j in sorted(self.jobs.items())]
            if self.everything and self.jenkins:
                known = {j.get("job") for j in self.jobs.values()}
                found = await self.jenkins.get("/api/json", tree="jobs[fullName,color,jobs[fullName,color]]")
                for entry in found.get("jobs", []):
                    for item in [entry, *entry.get("jobs", [])]:
                        if item.get("fullName") and item["fullName"] not in known:
                            out.append({"job": item["fullName"], "kind": "jenkins", "status": item.get("color"),
                                        "can_cancel": True})
            return out
        job = self.job(args["job"], args.get("parameters", {}))
        if name == "set_job_enabled" and self.everything:
            verb = "enable" if args["enabled"] else "disable"
            await self.jenkins.request("POST", f"{self.jenkins_path(job)}/{verb}", raw=True)
            return {"job": args["job"], "enabled": args["enabled"]}
        if name == "delete_job" and self.everything:
            await self.jenkins.request("POST", f"{self.jenkins_path(job)}/doDelete", raw=True)
            return {"job": args["job"], "deleted": True}
        if name == "trigger":
            return await self.trigger(args["job"], job, args["request_id"], self.parameters(job, args.get("parameters", {})))
        if name == "cancel" and not job.get("cancel"):
            raise Refused("this job does not allow cancelling")
        return await getattr(self, job["kind"] + "_run")(name, job, args.get("run"))

    async def trigger(self, label, job, request_id, parameters):
        key = f"{label}:{request_id}"
        if key in self.requests:
            return {**self.requests[key], "repeated": True}
        # Recorded before sending, so a lost reply cannot lead to a second start.
        self.remember(key, {"state": "unknown", "note": "Sent; no confirmation. Check job_runs before using a new request_id."})
        if job["kind"] == "jenkins":
            path = self.jenkins_path(job) + ("/buildWithParameters" if job.get("parameters") else "/build")
            reply = await self.jenkins.request("POST", path, raw=True, params=parameters)
            result = {"state": "queued", "queue": reply.headers.get("location")}
        else:
            path = f"/repos/{job['repository']}/actions/workflows/{quote(job['workflow'])}/dispatches"
            await self.github.request("POST", path, raw=True, json={"ref": job["ref"], "inputs": parameters})
            result = {"state": "queued", "note": "GitHub returns no run number; find it with job_runs."}
        self.remember(key, result)
        return result

    @staticmethod
    def jenkins_path(job):
        return "".join(f"/job/{quote(part)}" for part in job["job"].split("/"))

    async def jenkins_run(self, name, job, run):
        base = self.jenkins_path(job)
        if name == "job_runs":
            return (await self.jenkins.get(base + "/api/json", tree="builds[number,result,building,timestamp]{0,20}"))["builds"]
        if name == "run_status":
            return await self.jenkins.get(f"{base}/{run}/api/json", tree="number,result,building,timestamp,duration")
        if name == "run_log":
            return {"log": scrub((await self.jenkins.request("GET", f"{base}/{run}/consoleText", raw=True)).text)}
        await self.jenkins.request("POST", f"{base}/{run}/stop", raw=True)
        return {"run": run, "requested": "stop", "note": "Check run_status before reporting it stopped."}

    async def github_run(self, name, job, run):
        base = f"/repos/{job['repository']}/actions"
        if name == "job_runs":
            data = await self.github.get(f"{base}/workflows/{quote(job['workflow'])}/runs", per_page=20)
            return [{k: r.get(k) for k in ("id", "status", "conclusion", "head_branch", "created_at", "html_url")}
                    for r in data["workflow_runs"]]
        found = await self.github.get(f"{base}/runs/{run}")
        # A run ID from another workflow is another job.
        if not str(found.get("path", "")).startswith(f".github/workflows/{job['workflow']}"):
            raise Refused("that run does not belong to this job")
        if name == "run_status":
            return {k: found.get(k) for k in ("id", "status", "conclusion", "head_branch", "created_at", "updated_at")}
        if name == "run_log":
            jobs = (await self.github.get(f"{base}/runs/{run}/jobs"))["jobs"]
            return {"jobs": [{"name": j["name"], "conclusion": j.get("conclusion"),
                              "failed_steps": [x["name"] for x in j.get("steps", []) if x.get("conclusion") == "failure"]}
                             for j in jobs]}
        await self.github.request("POST", f"{base}/runs/{run}/cancel", raw=True)
        return {"run": run, "requested": "cancel", "note": "Check run_status before reporting it cancelled."}


def from_environment(env):
    jenkins = env.get("JENKINS_URL") and client(env["JENKINS_URL"], auth=(env["JENKINS_USER"], env["JENKINS_TOKEN"]))
    github = env.get("GITHUB_TOKEN") and client(env.get("GITHUB_API_URL", "https://api.github.com"), {
        "Authorization": "Bearer " + env["GITHUB_TOKEN"], "Accept": "application/vnd.github+json"})
    names = catalogue(env, "CI_CATALOGUE")
    return Ci(names.get("jobs", {}), jenkins, github, env.get("CI_STATE"), everything=names.get("everything", False))


if __name__ == "__main__":
    serve(from_environment(os.environ), 8011)
