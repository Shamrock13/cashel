"""Reading Cisco configs as lines with indented children."""

from cashel.cisco_config import CiscoConfig


def read(tmp_path, text):
    path = tmp_path / "asa.cfg"
    path.write_text(text)
    return CiscoConfig(str(path))


def children(config, start):
    (line,) = config.find_objects(rf"^{start}")
    return [child.text.strip() for child in line.children]


def test_children_are_the_lines_one_level_below(tmp_path):
    config = read(
        tmp_path,
        "policy-map global\n class one\n  inspect dns\n class two\nssh version 2\n",
    )
    assert children(config, "policy-map") == ["class one", "class two"]
    assert children(config, " class one") == ["inspect dns"]
    assert children(config, "ssh") == []


def test_comments_and_blank_lines_do_not_split_a_block(tmp_path):
    config = read(
        tmp_path, "interface G0/0\n nameif outside\n!\n\n security-level 0\n!\nntp x\n"
    )
    assert children(config, "interface") == ["nameif outside", "security-level 0"]


def test_banner_does_not_swallow_the_next_line(tmp_path):
    config = read(tmp_path, "banner motd hello\nssh 0 0 outside\n")
    assert children(config, "banner") == []
    assert len(config.find_objects("^ssh ")) == 1


def test_windows_line_ends_and_odd_bytes(tmp_path):
    path = tmp_path / "asa.cfg"
    path.write_bytes(b"object network A\r\n host 10.0.0.1\r\ndescription caf\xe9\r\n")
    assert children(CiscoConfig(str(path)), "object") == ["host 10.0.0.1"]
