"""Testing only part of the harvest must not mean testing only one source.

The first version sliced `links[:max_test]` off the front of the concatenated
harvest, so a 490-link source listed first consumed the whole 400-item budget
and a 920-link source contributed one link. The pool became 100% one protocol
and the majority of the harvest was never tried at all.
"""
from collections import Counter

from proxgate.collector import sample_fairly
from proxgate.links import parse_many


class _Fetch:
    def __init__(self, texts):
        self.texts = texts
        self.text = "\n".join(texts)


def _links(n, scheme="ss", host="h"):
    """n distinct fake links, all parseable."""
    return "\n".join(
        "%s://YWVzLTI1Ni1nY206cGFzcw==@%s%d.example:8388#l%d" % (scheme, host, i, i)
        for i in range(n)
    )


def test_a_small_budget_still_reaches_the_second_source():
    """The exact production shapes: 490 first, 920 second, 400 budget."""
    fetch = _Fetch([_links(490), _links(920, host="v")])

    picked = sample_fairly(fetch, 400)

    origins = Counter(link.server[0] for link in picked)
    assert len(picked) == 400
    # The second source must be represented in proportion, not by one link.
    assert origins["v"] > 150, "second source was starved: %s" % origins
    assert origins["h"] > 80


def test_every_source_gets_at_least_one_slot():
    fetch = _Fetch([_links(2000), _links(5, host="tiny")])
    picked = sample_fairly(fetch, 100)
    assert any(link.server.startswith("tiny") for link in picked)


def test_whole_harvest_is_used_when_it_fits():
    fetch = _Fetch([_links(10), _links(20, host="v")])
    picked = sample_fairly(fetch, 400)
    assert len(picked) == 30


def test_sampling_is_spread_through_a_source_not_taken_from_its_front():
    """Feeds are often grouped by protocol, so a prefix is a biased sample."""
    fetch = _Fetch([_links(1000)])
    picked = sample_fairly(fetch, 100)

    numbers = sorted(int(link.server[1:].split(".")[0]) for link in picked)
    assert len(numbers) == 100
    # A front slice would stop at 99; spreading must reach the end of the feed.
    assert numbers[-1] > 900
    assert numbers[0] < 20


def test_empty_harvest_yields_nothing():
    assert sample_fairly(_Fetch([]), 400) == []
    assert sample_fairly(_Fetch(["", ""]), 400) == []


def test_duplicate_link_across_sources_is_not_tested_twice():
    same = _links(10)
    picked = sample_fairly(_Fetch([same, same]), 400)
    assert len({link.tag for link in picked}) == len(picked)
