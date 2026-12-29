import re
from dataclasses import dataclass
from typing import Literal

from .constants import STRUCTURED_FIELD_KEY_PATTERN
from .query_encoding import _validate_query_parameter_name

type ComponentParameter = tuple[Literal["sf", "bs", "tr", "req"], bool] | tuple[Literal["key", "name"], str]

DERIVED_COMPONENTS = frozenset(
    {
        "@method",
        "@target-uri",
        "@authority",
        "@scheme",
        "@request-target",
        "@path",
        "@query",
        "@query-param",
        "@status",
    }
)

BOOLEAN_PARAMETERS = frozenset({"sf", "bs", "tr", "req"})
STRING_PARAMETERS = frozenset({"key", "name"})

# RFC 9110, Section 5.1: HTTP field names must be valid tokens
# (Section 5.6.2). RFC 9421, Section 2.1, additionally requires
# field names in component identifiers to be lowercase.
FIELD_NAME_PATTERN = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]+")


@dataclass(frozen=True)
class Component:
    name: str
    parameters: tuple[ComponentParameter, ...] = ()

    def __post_init__(self) -> None:
        # Validate and normalise component name.
        if self.name.startswith("@"):
            if self.name not in DERIVED_COMPONENTS:
                raise ValueError(
                    f"Unknown derived component: {self.name}. "
                    f"Allowed components: {', '.join(sorted(DERIVED_COMPONENTS))}"
                )

        else:
            name = self.name.lower()
            if not self.name.isascii() or not FIELD_NAME_PATTERN.fullmatch(name):
                raise ValueError(
                    f"Invalid HTTP field name: {self.name!r}. "
                    "Field names must not be empty and may only contain "
                    "ASCII letters, digits, and the following characters: "
                    "! # $ % & ' * + - . ^ _ ` | ~"
                )

            object.__setattr__(self, "name", name)

        # Parameters must be immutable, including each individual pair.
        if not isinstance(self.parameters, tuple):
            raise ValueError("Component parameters must be a tuple")

        # Validate parameter names and values.
        seen: set[str] = set()

        for parameter in self.parameters:
            if not isinstance(parameter, tuple) or len(parameter) != 2:
                raise ValueError("Each component parameter must be a two-element tuple")
            name, value = parameter
            if name in seen:
                raise ValueError(f"Duplicate parameter: {name}")

            seen.add(name)

            if name in BOOLEAN_PARAMETERS:
                if type(value) is not bool:
                    raise ValueError(f"{name} must be a boolean")
                if not value:
                    raise ValueError(f"{name} must be True when present")
            elif name in STRING_PARAMETERS:
                if not isinstance(value, str):
                    raise ValueError(f"{name} must be a string")
                if name == "name":
                    _validate_query_parameter_name(value)
                elif name == "key" and not STRUCTURED_FIELD_KEY_PATTERN.fullmatch(value):
                    raise ValueError(f"Invalid Structured Field dictionary key: {value!r}")
            else:
                raise ValueError(f"Unknown parameter: {name}")

        # Validate parameter applicability.
        if self.name.startswith("@"):
            allowed = {"req"}

            if self.name == "@query-param":
                allowed.add("name")
        else:
            allowed = {"sf", "key", "bs", "tr", "req"}

        if invalid := seen - allowed:
            raise ValueError(f"Invalid parameters for {self.name}: {invalid}")

        # Query parameter components require a name.
        if self.name == "@query-param" and "name" not in seen:
            raise ValueError("@query-param requires name")

        # Status belongs exclusively to a response.
        if self.name == "@status" and "req" in seen:
            raise ValueError("@status cannot reference a request")

        # Binary wrapping is incompatible with structured fields.
        if "bs" in seen and seen & {"sf", "key"}:
            raise ValueError("bs cannot be combined with sf or key")

    # --- Equality ---

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Component):
            return NotImplemented

        return self.name == other.name and frozenset(self.parameters) == frozenset(other.parameters)

    def __hash__(self) -> int:
        return hash((self.name, frozenset(self.parameters)))

    # --- Properties ---

    def has_parameter(self, name: str) -> bool:
        return any(key == name for key, _ in self.parameters)

    def get_parameter(self, name: str) -> str | bool | None:
        for key, value in self.parameters:
            if key == name:
                return value
        return None

    @property
    def is_derived(self) -> bool:
        return self.name.startswith("@")

    @property
    def from_request(self) -> bool:
        return self.has_parameter("req")

    @property
    def from_trailer(self) -> bool:
        return self.has_parameter("tr")

    @property
    def strict_serialisation(self) -> bool:
        return self.has_parameter("sf")

    @property
    def byte_sequence(self) -> bool:
        return self.has_parameter("bs")

    @property
    def dictionary_key(self) -> str | None:
        value = self.get_parameter("key")
        return value if isinstance(value, str) else None

    @property
    def query_param_name(self) -> str | None:
        value = self.get_parameter("name")
        return value if isinstance(value, str) else None
