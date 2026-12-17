"""Network/operator alias and per-(device, network) profile key tests."""
from proxgate import networks


def test_network_aliases_normalize():
    assert networks.normalize_network("WiFi") == "wifi"
    assert networks.normalize_network("وای‌فای") == "wifi"
    assert networks.normalize_network("ایرانسل") == "irancell"
    assert networks.normalize_network("MTN Irancell") == "irancell"
    assert networks.normalize_network("همراه اول") == "mci"
    assert networks.normalize_network("MCI") == "mci"
    assert networks.normalize_network("shatel") == "shatel"
    assert networks.normalize_network("") == "unknown"


def test_profile_keys_keep_legacy_device_key_when_network_unknown():
    assert networks.profile_key("laptop-a", None) == "laptop-a"
    assert networks.profile_key("laptop-a", "unknown") == "laptop-a"
    assert networks.profile_key("laptop-a", "wifi") == "laptop-a::wifi"
    assert networks.profile_key("laptop-a", "ایرانسل") == "laptop-a::irancell"
    assert networks.network_label("mci") == "همراه اول"
    assert networks.network_label("ایرانسل") == "ایرانسل"
