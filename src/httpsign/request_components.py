from .component import Component
from .content_digest import _ContentDigestFormatError
from .request_context import HTTPRequestContext


def _request_query_parameter(component: Component, context: HTTPRequestContext) -> str | None:
    name = component.query_param_name
    if name is None:
        raise ValueError("@query-param requires name")

    values = context.query_parameter_values(name)
    if len(values) > 1:
        raise ValueError(f"Repeated query parameter: {name}")
    return values[0] if values else None


def _request_component_available(
    component: Component,
    *,
    context: HTTPRequestContext,
) -> bool:
    """Check component availability against the request context."""
    match component.name:
        case "@method":
            return bool(context.method)

        case "@status":
            return False

        case "@authority":
            return bool(context.parsed_url.netloc)

        case "@scheme":
            return bool(context.parsed_url.scheme)

        case "@request-target" if context.method == "CONNECT":
            # The request model does not carry the original CONNECT request line.
            raise ValueError("CONNECT request-target is not supported")

        case "@query-param":
            return _request_query_parameter(component, context) is not None

        case _ if component.is_derived:
            # An empty path or query is still a valid derived component.
            return True

        case _:
            if not context.header_values(component.name):
                return False
            if component.dictionary_key is None:
                return True
            try:
                return component.dictionary_key in context.header_dictionary(component.name)
            except ValueError as exc:
                if component.name == "content-digest":
                    raise _ContentDigestFormatError(str(exc)) from exc
                raise
