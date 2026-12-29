import pytest

from httpsign import Component


@pytest.mark.parametrize("parameters", ([], [("sf", True)]))
def test_component_parameters_must_be_a_tuple(parameters):
    with pytest.raises(ValueError, match="Component parameters must be a tuple"):
        Component("example", parameters)


@pytest.mark.parametrize("parameters", ((["sf", True],), (("sf",),), (("sf", True, False),)))
def test_component_parameter_pairs_must_be_two_element_tuples(parameters):
    with pytest.raises(ValueError, match="Each component parameter must be a two-element tuple"):
        Component("example", parameters)


def test_immutable_parameter_pairs_preserve_order():
    component = Component("example", (("sf", True), ("key", "item")))
    assert component.parameters == (("sf", True), ("key", "item"))
    assert component == Component("example", (("key", "item"), ("sf", True)))
    assert hash(component) == hash(Component("example", (("key", "item"), ("sf", True))))


@pytest.mark.parametrize(
    "name",
    (
        "user id",
        "façade",
        "a~b",
        "A%2fB",
        "%61bc",
        "a+b",
        "a/b",
        "%",
        "%2",
        "%GG",
        "%FF",
        "%C3",
        "%ED%A0%80",
    ),
)
def test_noncanonical_query_parameter_name_rejected(name):
    with pytest.raises(ValueError, match="Invalid @query-param name"):
        Component("@query-param", (("name", name),))


@pytest.mark.parametrize(
    "name",
    ("", "Pet", "abc", "user%20id", "fa%C3%A7ade", "a%7Eb", "A%2FB", "a%2Bb", "*-._", "%25", "%25FF", "%00"),
)
def test_canonical_query_parameter_name_preserved(name):
    assert Component("@query-param", (("name", name),)).query_param_name == name


@pytest.mark.parametrize("key", ("", "Admin", "1item", "-item", "_item", "a b", "a/b", "a%20b", "façade"))
def test_invalid_dictionary_key_rejected(key):
    with pytest.raises(ValueError, match="Invalid Structured Field dictionary key"):
        Component("x-dict", (("key", key),))


@pytest.mark.parametrize("key", ("admin", "sha-512", "*", "*item", "a1_.*-"))
def test_valid_dictionary_key_preserved(key):
    assert Component("x-dict", (("key", key),)).dictionary_key == key


@pytest.mark.parametrize("flag", ("sf", "bs", "req", "tr"))
def test_false_component_flags_rejected(flag):
    with pytest.raises(ValueError, match=f"{flag} must be True when present"):
        Component("example", ((flag, False),))
