"""The Rust sandbox image variants: a project's pinned toolchain and the native build packages."""
import pytest

from aegis import cli
from aegis import sandbox_image as si


def test_default_rust_image_is_unchanged():
    base = si.rust_dockerfile_text()
    assert "rustup toolchain" not in base and "libssl-dev" not in base and si.rust_tag() == si.RUST_LOCAL_TAG


def test_toolchain_and_native_packages_are_added_before_dropping_root():
    text = si.rust_dockerfile_text("1.90.0", native_libs=True)
    assert "libssl-dev" in text and "ca-certificates" in text
    assert text.index("rustup toolchain install 1.90.0") < text.index("ENV RUSTUP_TOOLCHAIN=1.90.0") < text.index("USER sandbox")
    assert si.rust_tag("1.90.0", True) == "aegis-sandbox-rust1.90.0-native:local"


@pytest.mark.parametrize("bad", ["nightly", "1.90.0; rm -rf /", "stable", ""])
def test_only_a_plain_stable_version_is_accepted(bad):
    with pytest.raises(ValueError):
        si.rust_dockerfile_text(bad)


def test_pinned_toolchain_reads_the_nearest_file(tmp_path):
    (tmp_path / "rust/main").mkdir(parents=True)
    assert si.pinned_toolchain(str(tmp_path), "rust/main") is None
    (tmp_path / "rust-toolchain").write_text("1.80.1\n")
    assert si.pinned_toolchain(str(tmp_path), "rust/main") == "1.80.1"
    (tmp_path / "rust/main/rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.90.0"\n')
    assert si.pinned_toolchain(str(tmp_path), "rust/main") == "1.90.0"
    (tmp_path / "rust/main/rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly-2026-01-01"\n')
    assert si.pinned_toolchain(str(tmp_path), "rust/main") is None


def test_cli_refuses_rust_options_for_other_images(capsys):
    assert cli.main(["sandbox", "build", "--go", "--native-libs"]) == 2
    assert cli.main(["sandbox", "build", "--rust", "--toolchain", "nightly"]) == 2
