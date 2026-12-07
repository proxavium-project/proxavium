import pytest

from app import nginx
from app.db import AccessList, ProxyHost, Stream
from app.security import htpasswd_hash


def add_host(db, **kw):
    data = dict(domains=["app.test"], servers=[{"address": "127.0.0.1:9001", "weight": 1, "backup": False,
                                                 "max_fails": 3, "fail_timeout": 10}], health={})
    data.update(kw)
    h = ProxyHost(**data)
    db.add(h)
    db.flush()
    return h


def test_render_and_nginx_accepts(db):
    acl = AccessList(name="Intern", rules=[{"action": "allow", "address": "10.0.0.0/8"}],
                     users=[{"username": "bob", "hash": htpasswd_hash("pw")}], satisfy="any")
    db.add(acl)
    db.flush()
    add_host(db, access_list_id=acl.id, lb_method="least_conn")
    add_host(db, kind="redirect", domains=["old.test"], servers=[], redirect_target="https://new.test")
    if nginx.has_stream_module():
        db.add(Stream(listen_port=15432, protocol="both", servers=[{"address": "127.0.0.1:5432", "weight": 1,
                      "backup": False, "max_fails": 3, "fail_timeout": 10}], health={}))
    db.flush()
    files = nginx.render(db)
    assert "auth_basic_user_file htpasswd/acl-1;" in files["http.d/host-1.conf"]
    assert "satisfy any;" in files["http.d/host-1.conf"]
    assert "return 301 https://new.test$request_uri;" in files["http.d/host-2.conf"]
    nginx.test_files(files)  # raises on errors


def test_invalid_custom_config_rejected_and_rolled_back(db):
    with pytest.raises(nginx.ConfigError) as e:
        with nginx.config_change(db):
            add_host(db, custom_config="das ist kein nginx;")
    assert "unknown directive" in str(e.value)
    assert db.query(ProxyHost).count() == 0


def test_http2_syntax_by_version(db, monkeypatch):
    from app import certs
    from app.db import Certificate
    c = Certificate(name="x", provider="custom", domains=["app.test"], status="valid")
    db.add(c)
    db.flush()
    add_host(db, certificate_id=c.id)
    monkeypatch.setattr(certs, "cert_files", lambda _c: ("/c.pem", "/k.pem"))
    nginx.nginx_version.cache_clear()
    monkeypatch.setattr(nginx, "nginx_version", lambda: (1, 27, 0))
    assert "http2 on;" in nginx.render(db)["http.d/host-1.conf"]
    monkeypatch.setattr(nginx, "nginx_version", lambda: (1, 24, 0))
    assert "listen 443 ssl http2;" in nginx.render(db)["http.d/host-1.conf"]


def test_health_down_marks_server_but_fail_open(db, monkeypatch):
    servers = [{"address": a, "weight": 1, "backup": False, "max_fails": 3, "fail_timeout": 10}
               for a in ("127.0.0.1:1", "127.0.0.1:2")]
    add_host(db, servers=servers, health={"enabled": True})
    monkeypatch.setattr(nginx.health.monitor, "down_addresses", lambda k, i: {"127.0.0.1:1"})
    conf = nginx.render(db)["http.d/host-1.conf"]
    assert "127.0.0.1:1 weight=1 max_fails=3 fail_timeout=10s down;" in conf
    monkeypatch.setattr(nginx.health.monitor, "down_addresses", lambda k, i: {"127.0.0.1:1", "127.0.0.1:2"})
    assert " down;" not in nginx.render(db)["http.d/host-1.conf"]


def test_log_format_crowdsec_compatible(db):
    """crowdsecurity/nginx-logs erwartet '<vhost> <remote_addr> - <user> [<zeit>] "<request>" <status> ...'"""
    conf = nginx.render(db)["nginx.conf"]
    assert "log_format proxavium '$host $remote_addr - $remote_user [$time_local] \"$request\" '" in conf
    assert "'$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" '" in conf
