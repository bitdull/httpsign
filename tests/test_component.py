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
