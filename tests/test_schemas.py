import pytest
from pydantic import ValidationError

from app.schemas import AccessListIn, ProxyHostIn, StreamIn


def host(**kw):
    base = {"domains": ["app.example.com"], "servers": [{"address": "10.0.0.1:8080"}]}
    base.update(kw)
    return ProxyHostIn(**base)


def test_domains_normalized():
    h = host(domains=["App.Example.com.", "app.example.com", "*.example.com"])
    assert h.domains == ["app.example.com", "*.example.com"]


@pytest.mark.parametrize("bad", ["exa mple.com", "a;b.com", "example.com{", "-x.com"])
def test_bad_domains(bad):
    with pytest.raises(ValidationError):
        host(domains=[bad])


@pytest.mark.parametrize("addr", ["10.0.0.1:80", "backend:8080", "[2001:db8::1]:443", "my-svc.internal:3000"])
def test_good_addresses(addr):
    host(servers=[{"address": addr}])


@pytest.mark.parametrize("addr", ["10.0.0.1", "10.0.0.1:99999", "x:80; return 200", "a b:80", "[::1:80"])
def test_bad_addresses(addr):
    with pytest.raises(ValidationError):
        host(servers=[{"address": addr}])


def test_redirect_needs_url():
    with pytest.raises(ValidationError):
        ProxyHostIn(kind="redirect", domains=["a.de"], redirect_target="https://x.de; evil")
    ProxyHostIn(kind="redirect", domains=["a.de"], redirect_target="https://x.de/pfad")


def test_backup_only_not_allowed():
    with pytest.raises(ValidationError):
        host(servers=[{"address": "a:1", "backup": True}])


def test_acl_cidr_normalized():
    a = AccessListIn(name="x", rules=[{"action": "allow", "address": "192.168.1.7/24"}])
    assert a.rules[0].address == "192.168.1.0/24"


def test_stream_health_forced_tcp():
    s = StreamIn(listen_port=5432, servers=[{"address": "db:5432"}], health={"enabled": True, "type": "http"})
    assert s.health.type == "tcp"


def test_target_label_is_tidied_and_limited():
    assert host(target_label="  DOCKERSRV22 \n").target_label == "DOCKERSRV22"
    assert host(target_label="NAS  01").target_label == "NAS 01"
    with pytest.raises(ValidationError):
        host(target_label="A" * 65)


def test_env_reads_empty_as_unset(monkeypatch):
    from app.config import env
    monkeypatch.setenv("PROXAVIUM_RELOAD_TIMEOUT", "")
    assert env("PROXAVIUM_RELOAD_TIMEOUT", "15") == "15"
    monkeypatch.setenv("PROXAVIUM_RELOAD_TIMEOUT", "30")
    assert env("PROXAVIUM_RELOAD_TIMEOUT", "15") == "30"


def _certbot_lineage(le, name):
    """Lay out a lineage the way certbot does: files in archive/, relative symlinks in live/."""
    import os
    (le / "archive" / name).mkdir(parents=True)
    (le / "live" / name).mkdir(parents=True)
    (le / "renewal").mkdir(exist_ok=True)
    for f in ("fullchain", "privkey", "cert", "chain"):
        (le / "archive" / name / f"{f}1.pem").write_text(f)
        os.symlink(f"../../archive/{name}/{f}1.pem", le / "live" / name / f"{f}.pem")
    (le / "renewal" / f"{name}.conf").write_text(
        f"version = 2.0\narchive_dir = {le}/archive/{name}\ncert = {le}/live/{name}/cert.pem\n"
        f"privkey = {le}/live/{name}/privkey.pem\nfullchain = {le}/live/{name}/fullchain.pem\n")


def test_certbot_lineage_migration(tmp_path):
    """Lineages created under the legacy prefix are renamed once - directories, the relative symlinks
    in live/ and the paths in renewal/*.conf - and the files stay readable afterwards."""
    from app.certs import LEGACY_LINEAGE_PREFIX as OLD, LINEAGE_PREFIX as NEW, migrate_lineages
    le = tmp_path / "letsencrypt"
    _certbot_lineage(le, f"{OLD}-3")
    _certbot_lineage(le, f"{NEW}-4")
    assert migrate_lineages(le) == 1
    live = le / f"live/{NEW}-3"
    assert live.is_dir() and not (le / f"live/{OLD}-3").exists()
    assert (live / "fullchain.pem").read_text() == "fullchain"          # symlink resolves again
    assert (live / "privkey.pem").exists() and (live / "chain.pem").exists()
    conf = (le / f"renewal/{NEW}-3.conf").read_text()
    assert OLD not in conf and f"{le}/live/{NEW}-3/cert.pem" in conf and f"{le}/archive/{NEW}-3" in conf
    assert not (le / f"renewal/{OLD}-3.conf").exists()
    assert (le / f"live/{NEW}-4/fullchain.pem").read_text() == "fullchain"   # untouched
    assert migrate_lineages(le) == 0


def test_certbot_lineage_migration_repairs_dangling_symlinks(tmp_path):
    """Directories already renamed but symlinks still pointing at the legacy name (state left by an
    earlier version of the migration) are repaired on the next start."""
    import os
    from app.certs import LEGACY_LINEAGE_PREFIX as OLD, LINEAGE_PREFIX as NEW, migrate_lineages
    le = tmp_path / "letsencrypt"
    _certbot_lineage(le, f"{NEW}-5")
    for f in ("fullchain", "privkey"):
        link = le / f"live/{NEW}-5/{f}.pem"
        link.unlink(); os.symlink(f"../../archive/{OLD}-5/{f}1.pem", link)
    assert not (le / f"live/{NEW}-5/fullchain.pem").exists()                 # dangling
    assert migrate_lineages(le) == 0
    assert (le / f"live/{NEW}-5/fullchain.pem").read_text() == "fullchain"
    assert (le / f"live/{NEW}-5/privkey.pem").read_text() == "privkey"
