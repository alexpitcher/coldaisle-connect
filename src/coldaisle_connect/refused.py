"""A provider's own guard, raised before it has changed anything."""
MARK = "Refused before any change: "


class Refused(ValueError):
    def __str__(self):
        return MARK + super().__str__()
