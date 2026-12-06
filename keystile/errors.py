"""Error types. Every failure the library reports is a KeystileError."""


class KeystileError(Exception):
    """Base class for every error raised on purpose by keystile."""


class DERError(KeystileError):
    """The bytes are not valid DER."""


class PEMError(KeystileError):
    """The text is not a valid PEM block."""


class ParseError(KeystileError):
    """Valid DER, but not a valid certificate, CRL or extension."""


class UnsupportedError(KeystileError):
    """A well-formed algorithm or structure keystile does not implement."""


class SignatureError(KeystileError):
    """A signature did not verify."""


class ValidationError(KeystileError):
    """Path validation failed. `code` is a stable short identifier."""

    def __init__(self, code: str, message: str, depth: int | None = None):
        super().__init__(message)
        self.code = code
        self.depth = depth
