#!/usr/bin/env python3
"""Confira o certificado TLS dos seus domínios antes de ele vencer.

Certificado vencido derruba o seu site com um erro que o seu usuário lê
como "site inseguro" — e, na prática, ele só descobre quando já venceu.
Este verificador conecta no host, lê o certificado que o servidor
apresenta e responde o que importa para você agir: quantos dias faltam,
quem emitiu, para quais nomes ele vale e qual protocolo foi negociado.

Uso:
    python ssl_certificate_checker.py exemplo.com.br
    python ssl_certificate_checker.py exemplo.com.br api.exemplo.com.br:8443
    python ssl_certificate_checker.py --warn-days 45 --json exemplo.com.br

Código de saída (pensado para você rodar no cron ou no CI):
    0  todos os certificados saudáveis
    1  algum certificado vencendo, vencido ou com nome que não cobre o host
    2  não foi possível conectar ou ler o certificado de algum host

Sem dependências: só a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

CERT_DATE_FORMAT = "%b %d %H:%M:%S %Y %Z"


@dataclass
class CertificateReport:
    host: str
    port: int
    status: str  # "ok", "aviso", "critico" ou "erro"
    days_left: int | None = None
    expires_at: str | None = None
    issuer: str | None = None
    subject: str | None = None
    san: list[str] = field(default_factory=list)
    protocol: str | None = None
    cipher: str | None = None
    hostname_matches: bool | None = None
    problems: list[str] = field(default_factory=list)


def parse_target(raw: str) -> tuple[str, int]:
    """Aceita "host", "host:porta" e URL colada ("https://host/caminho")."""
    target = raw.strip()
    if "://" in target:
        target = target.split("://", 1)[1]
    target = target.split("/", 1)[0]
    if ":" in target:
        host, _, port = target.rpartition(":")
        if not port.isdigit():
            raise ValueError(f"porta inválida em {raw!r}")
        return host, int(port)
    if not target:
        raise ValueError(f"host vazio em {raw!r}")
    return target, 443


def _flatten_name(name: tuple) -> str:
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def hostname_matches(host: str, san: list[str], subject_cn: str | None) -> bool:
    """Confere o host contra os SANs, com curinga de um nível (*.exemplo.com)."""
    candidates = san or ([subject_cn] if subject_cn else [])
    host = host.lower()
    for candidate in candidates:
        candidate = candidate.lower()
        if candidate == host:
            return True
        if candidate.startswith("*."):
            suffix = candidate[1:]  # ".exemplo.com"
            if host.endswith(suffix) and host[: -len(suffix)].count(".") == 0:
                return True
    return False


def evaluate_certificate(
    host: str,
    port: int,
    cert: dict,
    *,
    warn_days: int = 30,
    now: datetime | None = None,
    protocol: str | None = None,
    cipher: str | None = None,
) -> CertificateReport:
    """Transforma o dict de getpeercert() em um relatório com veredito."""
    now = now or datetime.now(timezone.utc)
    expires = datetime.strptime(cert["notAfter"], CERT_DATE_FORMAT).replace(
        tzinfo=timezone.utc
    )
    days_left = (expires - now).days
    san = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]
    subject = _flatten_name(cert.get("subject", ()))
    cn = next(
        (value for rdn in cert.get("subject", ()) for key, value in rdn
         if key == "commonName"),
        None,
    )
    matches = hostname_matches(host, san, cn)

    problems: list[str] = []
    if days_left < 0:
        problems.append(f"certificado vencido há {-days_left} dia(s)")
    elif days_left <= warn_days:
        problems.append(f"vence em {days_left} dia(s) — renove agora")
    if not matches:
        problems.append(f"o certificado não cobre o host {host}")

    if days_left < 0 or not matches:
        status = "critico"
    elif problems:
        status = "aviso"
    else:
        status = "ok"

    return CertificateReport(
        host=host,
        port=port,
        status=status,
        days_left=days_left,
        expires_at=expires.date().isoformat(),
        issuer=_flatten_name(cert.get("issuer", ())),
        subject=subject,
        san=san,
        protocol=protocol,
        cipher=cipher,
        hostname_matches=matches,
        problems=problems,
    )


def check_host(
    host: str, port: int = 443, *, warn_days: int = 30, timeout: float = 10.0
) -> CertificateReport:
    """Conecta com SNI e lê o certificado apresentado pelo servidor.

    A verificação de cadeia fica ligada de propósito: se o certificado
    estiver vencido ou for autoassinado, o handshake falha — e é esse
    erro, traduzido, que você recebe, em vez de um relatório otimista.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                if not cert:
                    return CertificateReport(
                        host=host, port=port, status="erro",
                        problems=["o servidor não apresentou certificado"],
                    )
                cipher = tls.cipher()
                return evaluate_certificate(
                    host,
                    port,
                    cert,
                    warn_days=warn_days,
                    protocol=tls.version(),
                    cipher=cipher[0] if cipher else None,
                )
    except ssl.SSLCertVerificationError as exc:
        return CertificateReport(
            host=host, port=port, status="critico",
            problems=[f"verificação falhou: {exc.verify_message or exc}"],
        )
    except (OSError, ssl.SSLError) as exc:
        return CertificateReport(
            host=host, port=port, status="erro",
            problems=[f"não foi possível conectar: {exc}"],
        )


def format_report(report: CertificateReport) -> str:
    label = {"ok": "OK", "aviso": "AVISO", "critico": "CRÍTICO", "erro": "ERRO"}
    lines = [f"[{label[report.status]}] {report.host}:{report.port}"]
    if report.days_left is not None:
        lines.append(
            f"  vence em {report.days_left} dia(s) ({report.expires_at})"
        )
    if report.issuer:
        lines.append(f"  emissor: {report.issuer}")
    if report.san:
        lines.append(f"  cobre: {', '.join(report.san)}")
    if report.protocol:
        lines.append(f"  protocolo: {report.protocol} · cifra: {report.cipher}")
    for problem in report.problems:
        lines.append(f"  problema: {problem}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Confira a validade do certificado TLS dos seus domínios."
    )
    parser.add_argument("hosts", nargs="+", help="host, host:porta ou URL")
    parser.add_argument(
        "--warn-days", type=int, default=30,
        help="avisar quando faltarem no máximo N dias (padrão: 30)",
    )
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--json", action="store_true", help="saída em JSON")
    args = parser.parse_args(argv)

    reports = []
    for raw in args.hosts:
        try:
            host, port = parse_target(raw)
        except ValueError as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 2
        reports.append(
            check_host(host, port, warn_days=args.warn_days, timeout=args.timeout)
        )

    if args.json:
        print(json.dumps([asdict(r) for r in reports], ensure_ascii=False, indent=2))
    else:
        print("\n".join(format_report(r) for r in reports))

    if any(r.status == "erro" for r in reports):
        return 2
    if any(r.status in ("aviso", "critico") for r in reports):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
