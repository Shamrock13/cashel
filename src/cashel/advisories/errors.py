"""Advisory errors. Their messages are shown to users."""


class AdvisoryError(Exception):
    """An error with a message written for the person using Cashel.

    Never put another exception's text in *message*, since it can name server
    paths. Chain that exception with ``from`` instead, so that logs can show it.
    """

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class VersionError(AdvisoryError):
    """The typed version is not a full release number."""


class FeedError(AdvisoryError):
    """The advisory data could not be downloaded or read, or failed a check."""
