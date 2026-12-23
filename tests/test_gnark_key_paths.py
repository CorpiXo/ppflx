"""Where the ZKP keys and the proof service binary are looked up."""

from pathlib import Path

import pytest

from ppflx.core import gnark_keys
from ppflx.keys import he_elgamal


def test_keys_dir_is_the_environment_else_the_packaged_pinned_keys(monkeypatch, tmp_path):
    monkeypatch.delenv(gnark_keys.KEYS_DIR_ENV, raising=False)
    assert gnark_keys.keys_dir() == gnark_keys.PACKAGED_KEYS_DIR
    assert (gnark_keys.PACKAGED_KEYS_DIR / "manifest.json").is_file()

    monkeypatch.setenv(gnark_keys.KEYS_DIR_ENV, str(tmp_path))
    assert gnark_keys.keys_dir() == tmp_path


def test_keys_dir_from_the_environment_never_falls_back_to_the_packaged_keys(monkeypatch, tmp_path):
    empty = tmp_path / "keys"
    monkeypatch.setenv(gnark_keys.KEYS_DIR_ENV, str(empty))
    assert gnark_keys.keys_dir() == empty
    with pytest.raises(FileNotFoundError) as exc:
        gnark_keys.load_manifest()
    message = str(exc.value)
    assert str(empty) in message
    assert "--force" not in message
    assert gnark_keys.KEYS_DIR_ENV in message and gnark_keys.PK_DIR_ENV in message


def test_pk_dir_is_the_environment_else_the_ppflx_cache(monkeypatch, tmp_path):
    monkeypatch.delenv(gnark_keys.PK_DIR_ENV, raising=False)
    assert gnark_keys.pk_dir() == Path.home() / ".cache" / "ppflx" / "pk"

    monkeypatch.setenv(gnark_keys.PK_DIR_ENV, str(tmp_path))
    assert gnark_keys.pk_dir() == tmp_path


def test_key_dirs_expand_a_home_prefix(monkeypatch):
    monkeypatch.setenv(gnark_keys.KEYS_DIR_ENV, "~/k")
    monkeypatch.setenv(gnark_keys.PK_DIR_ENV, "~/p")
    assert gnark_keys.keys_dir() == Path.home() / "k"
    assert gnark_keys.pk_dir() == Path.home() / "p"


def test_gnark_binary_has_no_default(monkeypatch):
    monkeypatch.delenv(he_elgamal.BINARY_ENV, raising=False)
    with pytest.raises(FileNotFoundError, match=he_elgamal.BINARY_ENV):
        he_elgamal.gnark_binary()


def test_elgamal_generate_keeps_existing_keys_when_the_binary_is_missing(monkeypatch, tmp_path):
    secret, public = tmp_path / "secret_key.json", tmp_path / "public_key.json"
    secret.write_text("old secret")
    public.write_text("old public")
    monkeypatch.setenv(he_elgamal.BINARY_ENV, str(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError, match=he_elgamal.BINARY_ENV):
        he_elgamal.generate(str(secret), str(public), overwrite=True)
    assert secret.read_text() == "old secret" and public.read_text() == "old public"


def _stub_keygen(tmp_path: Path) -> Path:
    """A stand-in for the proof service: `elgamal-keygen <secret> <public>` writes both files."""
    stub = tmp_path / "gnark_service"
    pk = "ab" * 32
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$1" = elgamal-keygen ] || exit 2\n'
        f"printf '{{\"sk\": \"12345\", \"pk\": \"{pk}\"}}' > \"$2\"\n"
        f"printf '{{\"pk\": \"{pk}\"}}' > \"$3\"\n"
    )
    stub.chmod(0o755)
    return stub


def test_cli_elgamal_writes_to_the_secret_and_public_paths_given(monkeypatch, tmp_path):
    from ppflx.keys.cli import main

    monkeypatch.setenv(he_elgamal.BINARY_ENV, str(_stub_keygen(tmp_path)))
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    secret, public = tmp_path / "out" / "client.json", tmp_path / "out" / "server.json"

    main(["generate", "he_elgamal", "--secret", str(secret), "--public", str(public)])

    assert he_elgamal.load_client(str(secret))["sk"] == "12345"
    assert he_elgamal.load_server(str(public)) == "ab" * 32
    assert list(cwd.iterdir()) == []  # nothing, the shared secret included, lands in the cwd


def test_cli_elgamal_defaults_are_its_own_paths_not_he_tenseal_ones(monkeypatch, tmp_path):
    from ppflx.keys.cli import main

    monkeypatch.setenv(he_elgamal.BINARY_ENV, str(_stub_keygen(tmp_path)))
    monkeypatch.chdir(tmp_path)

    main(["generate", "he_elgamal"])

    assert (tmp_path / "keys" / "he_elgamal" / "secret_key.json").is_file()
    assert (tmp_path / "keys" / "he_elgamal" / "public_key.json").is_file()
    assert not (tmp_path / "keys" / "he_tenseal").exists()


def test_cli_elgamal_refuses_one_path_for_both_keys(monkeypatch, tmp_path):
    from ppflx.keys.cli import main

    monkeypatch.setenv(he_elgamal.BINARY_ENV, str(_stub_keygen(tmp_path)))
    same = tmp_path / "k.json"
    with pytest.raises(SystemExit) as exc:
        main(["generate", "he_elgamal", "--secret", str(same), "--public", str(same)])
    assert exc.value.code == 1
    assert not same.exists()
