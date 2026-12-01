import datetime as dt
import socket
import ssl
import warnings

from ..findings import Finding

LEGACY = {"TLSv1": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}


def analyze_tls(
    now: dt.datetime, verify_error: str | None, not_after: dt.datetime | None, legacy: dict[str, bool | None]
) -> list[Finding]:
    out = []
    if verify_error:
        out.append(
            Finding(
                "TLS-CERT-INVALID",
                "high",
                "Certificate validation failed",
                "Serve a trusted chain for this host name.",
                verify_error,
            )
        )
    elif not_after and not_after - now < dt.timedelta(days=21):
        out.append(
            Finding(
                "TLS-CERT-EXPIRING",
                "medium",
                "Certificate expires soon",
                "Renew it or fix automatic renewal.",
                not_after.date().isoformat(),
            )
        )
    accepted = [name for name, state in legacy.items() if state]
    if accepted:
        out.append(
            Finding("TLS-LEGACY", "medium", "Obsolete TLS versions accepted", "Require TLS 1.2 or newer.", ", ".join(accepted))
        )
    untested = [name for name, state in legacy.items() if state is None]
    if untested:
        out.append(
            Finding(
                "TLS-LEGACY-UNTESTED",
                "info",
                "Obsolete TLS versions could not be tested",
                "Verify with another tool, for example nmap ssl-enum-ciphers.",
                ", ".join(untested),
            )
        )
    return out


def certificate(address: str, host: str, port: int, timeout: float) -> tuple[str | None, dt.datetime | None]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((address, port), timeout) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return exc.verify_message, None
    expires = cert.get("notAfter") if cert else None
    if not isinstance(expires, str):
        return None, None
    return None, dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), dt.UTC)


def accepts_version(address: str, host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True: negotiated. False: the server refused. None: this machine could not test it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # protocol probe only, nothing is sent
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = context.maximum_version = version
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        with socket.create_connection((address, port), timeout) as raw, context.wrap_socket(raw, server_hostname=host):
            return True
    except ssl.SSLError as exc:
        local = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "UNSUPPORTED_PROTOCOL_VERSION")
        return None if (exc.reason or "") in local else False
    except (ConnectionResetError, ssl.CertificateError):
        return False
    except (OSError, ValueError):
        return None
