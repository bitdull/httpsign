from .component import Component
from .content_digest import _ContentDigestFormatError
from .message_context import HTTPRequestContext, HTTPResponseContext, MessageContext
from .structured_fields import _validate_structured_field_component


def _request_query_parameter(component: Component, context: HTTPRequestContext) -> str | None:
    name = component.query_param_name
    if name is None:
        raise ValueError("@query-param requires name")

    values = context.query_parameter_values(name)
    if len(values) > 1:
        raise ValueError(f"Repeated query parameter: {name}")
    return values[0] if values else None


def _validate_component_context(component: Component, context: MessageContext) -> None:
    """Check whether an identifier is valid for the supplied message context."""
    if component.from_trailer:
        raise ValueError(f"Trailer components are not supported: {component}")
    if isinstance(context, HTTPRequestContext):
        if component.from_request or component.name == "@status":
            raise ValueError(f"Invalid request component: {component}")
    elif component.from_request and context.request is None:
        raise ValueError(f"Originating request required for component: {component}")
    elif component.is_derived and component.name != "@status" and not component.from_request:
        raise ValueError(f"Request-derived component in response requires req: {component}")

    _validate_structured_field_component(component)


def _component_context(component: Component, context: MessageContext) -> MessageContext:
    """Select the message that supplies the component, without changing its identifier."""
    _validate_component_context(component, context)
    if component.from_request and isinstance(context, HTTPResponseContext):
        request = context.request
        assert request is not None
        _ = request.parsed_url
        return request
    return context


def _component_available(
    component: Component,
    *,
    context: MessageContext,
) -> bool:
    """Check component availability against the correct message context."""
    if component.name == "@status":
        # Request signing treats an optional status as absent.
        return isinstance(context, HTTPResponseContext)

    context = _component_context(component, context)

    if isinstance(context, HTTPRequestContext) and component.is_derived:
        return _request_derived_component_available(component, context)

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


def _request_derived_component_available(component: Component, context: HTTPRequestContext) -> bool:
    match component.name:
        case "@method":
            return bool(context.method)

        case "@authority":
            return bool(context.parsed_url.netloc)

        case "@scheme":
            return bool(context.parsed_url.scheme)

        case "@request-target" if context.method == "CONNECT":
            # The request model does not carry the original CONNECT request line.
            raise ValueError("CONNECT request-target is not supported")

        case "@request-target" if context.method == "OPTIONS" and not context.parsed_url.path:
            # A URI without a path does not reliably identify the asterisk form.
            raise ValueError("OPTIONS request-target without a path is not supported")

        case "@query-param":
            return _request_query_parameter(component, context) is not None

        case _:
            # An empty path or query is still a valid derived component.
            return True
