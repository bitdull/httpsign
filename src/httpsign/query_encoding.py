from urllib.parse import quote, unquote


def _encode_query_parameter(value: str) -> str:
    """Encode a decoded UTF-8 form parameter as required by RFC 9421, Section 2.2.8."""
    return quote(value, safe="*").replace("~", "%7E")


def _validate_query_parameter_name(name: str) -> None:
    """Require canonical encoding without modifying the component identifier."""
    try:
        canonical = _encode_query_parameter(unquote(name, encoding="utf-8", errors="strict"))
    except UnicodeError as exc:
        raise ValueError(f"Invalid @query-param name: {name!r}. Expected canonically percent-encoded UTF-8.") from exc
    if name != canonical:
        raise ValueError(f"Invalid @query-param name: {name!r}. Expected canonical encoding {canonical!r}.")
