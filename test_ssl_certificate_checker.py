"""Testes offline: nenhum teste aqui abre conexão de rede."""

from datetime import datetime, timezone

import pytest

from ssl_certificate_checker import (
    evaluate_certificate,
    hostname_matches,
    parse_target,
)

NOW = datetime(2026, 12, 26, tzinfo=timezone.utc)


def fake_cert(not_after="Mar 26 12:00:00 2027 GMT", san=("exemplo.com.br",)):
    return {
        "notAfter": not_after,
        "subject": ((("commonName", "exemplo.com.br"),),),
        "issuer": ((("organizationName", "Let's Encrypt"),),),
        "subjectAltName": tuple(("DNS", name) for name in san),
    }


def test_certificado_saudavel_fica_ok():
    report = evaluate_certificate("exemplo.com.br", 443, fake_cert(), now=NOW)
    assert report.status == "ok"
    assert report.days_left == 90
    assert report.hostname_matches is True
    assert report.problems == []


def test_vencendo_dentro_da_janela_vira_aviso():
    cert = fake_cert(not_after="Jan 10 12:00:00 2027 GMT")
    report = evaluate_certificate("exemplo.com.br", 443, cert, now=NOW)
    assert report.status == "aviso"
    assert report.days_left == 15


def test_vencido_vira_critico():
    cert = fake_cert(not_after="Dec 01 12:00:00 2026 GMT")
    report = evaluate_certificate("exemplo.com.br", 443, cert, now=NOW)
    assert report.status == "critico"
    assert report.days_left < 0


def test_host_fora_do_san_vira_critico():
    report = evaluate_certificate("outro.com.br", 443, fake_cert(), now=NOW)
    assert report.status == "critico"
    assert report.hostname_matches is False


def test_curinga_cobre_um_nivel_so():
    assert hostname_matches("api.exemplo.com.br", ["*.exemplo.com.br"], None)
    assert not hostname_matches("a.b.exemplo.com.br", ["*.exemplo.com.br"], None)
    assert not hostname_matches("exemplo.com.br", ["*.exemplo.com.br"], None)


def test_parse_target_aceita_host_porta_e_url():
    assert parse_target("exemplo.com.br") == ("exemplo.com.br", 443)
    assert parse_target("api.exemplo.com.br:8443") == ("api.exemplo.com.br", 8443)
    assert parse_target("https://exemplo.com.br/login") == ("exemplo.com.br", 443)


def test_parse_target_rejeita_porta_invalida():
    with pytest.raises(ValueError):
        parse_target("exemplo.com.br:https")
