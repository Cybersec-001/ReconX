"""A URL with a bad port gets the same answer as any other unsupported port."""
import os

os.environ.setdefault("SECRET_KEY", "test-secret-key")

import pytest

import app as rx

FRIENDLY = 'Only standard web ports are supported.'


def test_a_port_that_is_not_a_number_is_refused_in_plain_words():
    with pytest.raises(ValueError) as caught:
        rx.public_target('http://example.com:abc/')
    assert str(caught.value) == FRIENDLY


def test_an_unusual_port_is_refused_the_same_way():
    with pytest.raises(ValueError) as caught:
        rx.public_target('http://example.com:8080/')
    assert str(caught.value) == FRIENDLY


def test_the_title_line_shows_the_plain_answer_not_the_parser_message():
    answer = rx.get_website_title('http://example.com:abc/')
    assert answer == FRIENDLY
    assert 'cast to integer' not in answer
