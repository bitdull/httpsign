from collections.abc import Sequence

from http_sf import parse as http_sf_parse
from http_sf import ser as http_sf_ser
from http_sf.types import ItemType as HttpSfItemType
from http_sf.types import ParamsType as HttpSfParamsType

from .component import Component
from .content_digest import _ContentDigestFormatError
from .request_components import _request_query_parameter
from .request_context import HTTPRequestContext


def _build_request_signature_base(
    context: HTTPRequestContext,
    *,
    components: Sequence[Component],
    signature_parameters: HttpSfParamsType,
) -> tuple[bytes, str]:
    """Build the signature base and its serialised signature parameters.

    The URL and components must already have been validated. The context
    contains the applicable headers, including any digests added by the signer.
    Component and parameter order must be preserved.
    """
    url = context.parsed_url
    port = url.port

    signature_base_lines: list[str] = []
    component_identifiers: list[HttpSfItemType] = [
        (component.name, dict(component.parameters)) for component in components
    ]

    for component, identifier in zip(components, component_identifiers, strict=True):
        match component.name:
            case "@method":
                value = context.method

            case "@target-uri":
                value = context.url
                if not url.path and context.method not in {"OPTIONS", "CONNECT"}:
                    # Origin-form requests use "/" for an empty path.
                    # Preserve the original scheme, authority and query spelling.
                    target, separator, query = value.partition("?")
                    value = f"{target}/{separator}{query}"

            case "@authority":
                if url.hostname is None:
                    raise ValueError("Missing hostname in target URI")
                value = url.hostname.lower()
                if ":" in value:
                    value = f"[{value}]"
                if port is not None and port != {"http": 80, "https": 443}.get(url.scheme):
                    value += f":{port}"

            case "@scheme":
                value = url.scheme.lower()

            case "@request-target":
                # The request model provides a URI, not the original request line.
                value = url.path or "/"
                if "?" in context.url:
                    value += "?" + url.query

            case "@path":
                value = url.path or "/"

            case "@query":
                value = "?" + url.query

            case "@query-param":
                parameter = _request_query_parameter(component, context)
                if parameter is None:
                    raise ValueError(f"Missing query parameter: {component.query_param_name}")
                value = parameter

            case _ if component.is_derived:
                raise ValueError(f"Unsupported request component: {component}")

            case _:
                try:
                    if component.byte_sequence:
                        value = http_sf_ser(
                            [v.encode("latin-1") for v in context.normalised_header_values(component.name)]
                        )
                    elif component.dictionary_key is not None:
                        members = context.header_dictionary(component.name)
                        # Serialise an Item or Inner List without its dictionary key.
                        value = http_sf_ser([members[component.dictionary_key]])
                    elif component.strict_serialisation:
                        # Digest and signature fields have defined dictionary types.
                        if component.name in {
                            "content-digest",
                            "repr-digest",
                            "want-content-digest",
                            "want-repr-digest",
                            "signature",
                            "signature-input",
                            "accept-signature",
                        }:
                            value = http_sf_ser(context.header_dictionary(component.name))
                        else:
                            # http_sf knows the types of additional registered/retrofit fields.
                            combined = ", ".join(context.normalised_header_values(component.name))
                            value = http_sf_ser(http_sf_parse(combined.encode("ascii"), name=component.name))
                    else:
                        value = ", ".join(context.normalised_header_values(component.name))
                    if component.name == "content-digest":
                        # Digest fields must be ASCII, including without sf or key.
                        value.encode("ascii")
                except (ValueError, KeyError) as exc:
                    if component.name == "content-digest":
                        raise _ContentDigestFormatError(str(exc)) from exc
                    raise

        if component.is_derived and (value != value.strip() or any(not 32 <= ord(c) <= 126 for c in value)):
            raise ValueError(f"Invalid derived component value: {component}")

        signature_base_lines.append(f"{http_sf_ser(identifier)}: {value}")

    signature_params = http_sf_ser([(component_identifiers, signature_parameters)])
    signature_base_lines.append(f'"@signature-params": {signature_params}')
    signature_base = "\n".join(signature_base_lines).encode("ascii")

    return signature_base, signature_params
