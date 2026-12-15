"""自签 TLS 证书：生成、检查、加载。

网页端要开 HTTPS 就得有证书。局域网内部使用没必要去买证书，用自签的就行，
这里把三件麻烦事封成三个函数：

* :func:`generate_self_signed` —— 生成一张自签证书，SAN 里自动带上本机主机名和
  所有本机 IPv4，省得浏览器报「证书名称不匹配」；
* :func:`load_server_context` —— 校验证书/私钥能不能真的用于 HTTPS，把
  「文件不存在」「证书和私钥不配套」这类问题翻译成一句能照做的中文；
* :func:`inspect_cert` —— 读出现有证书的有效期和覆盖的主机名，给界面显示用。

只依赖 cryptography（paramiko 已经带了这个库），不引入新依赖。
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
from typing import Iterable, Sequence

# 证书默认放在程序目录下的 certs 目录；配置里留空就用这两个路径
DEFAULT_CERT = os.path.join("certs", "server.crt")
DEFAULT_KEY = os.path.join("certs", "server.key")

# Chrome 从 2020 年起拒绝有效期超过 398 天的 TLS 证书（且不能点击绕过），
# 自签证书必须卡在这个线以内，否则用户会看到 NET::ERR_CERT_VALIDITY_TOO_LONG。
MAX_DAYS = 397


class CertToolError(RuntimeError):
    """证书相关错误。消息可以直接展示给用户。"""


# ---------------------------------------------------------------- 路径处理
def _resolve_path(base_dir: str, value: str, default: str) -> str:
    raw = (value or "").strip() or default
    raw = os.path.expandvars(os.path.expanduser(raw))
    if os.path.isabs(raw):
        return os.path.normpath(raw)
    return os.path.normpath(os.path.join(base_dir, raw))


def cert_paths(base_dir: str, cert: str = "", key: str = "") -> tuple[str, str]:
    """把配置里的证书/私钥路径解析成绝对路径（留空则用 certs 下的默认位置）。"""
    return _resolve_path(base_dir, cert, DEFAULT_CERT), _resolve_path(base_dir, key, DEFAULT_KEY)


def to_config_path(base_dir: str, path: str) -> str:
    """写回配置时尽量用相对程序目录的路径。

    这样把整个程序目录（连同 certs）复制到另一台机器上，配置依然有效。
    """
    base = os.path.abspath(base_dir)
    target = os.path.abspath(path)
    try:
        if os.path.commonpath([base, target]) == base:
            return os.path.relpath(target, base)
    except ValueError:  # 不同盘符
        pass
    return target


# ---------------------------------------------------------------- 主机名收集
def local_hosts() -> list[str]:
    """本机主机名 + 所有本机 IPv4。证书的 SAN 要覆盖它们，浏览器才不报名称不匹配。"""
    hosts: list[str] = ["localhost", "127.0.0.1"]

    def add(value: str) -> None:
        value = (value or "").strip()
        if value and value not in hosts:
            hosts.append(value)

    try:
        add(socket.gethostname())
        add(socket.getfqdn())
    except OSError:
        pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(str(info[4][0]))
    except OSError:
        pass

    return hosts


def _split_hosts(values: Iterable[str]) -> list[str]:
    """把 "10.20.1.5, 10.20.1.6" 这类输入拆成列表。"""
    result: list[str] = []
    for item in values or ():
        for piece in str(item).replace("，", ",").replace(",", " ").split():
            piece = piece.strip().strip("[]")
            if piece and piece not in result:
                result.append(piece)
    return result


def _san_entries(hosts: Sequence[str]):
    """把主机名/IP 转成 X.509 的 SAN 条目。"""
    from cryptography import x509

    entries = []
    for value in hosts:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(value)))
            continue
        except ValueError:
            pass
        try:
            # 中文计算机名在浏览器地址栏里会被转成 punycode，这里跟着转才匹配得上
            ascii_name = value if value.isascii() else value.encode("idna").decode("ascii")
        except (UnicodeError, UnicodeDecodeError):
            continue  # 带下划线之类不合规的名字就跳过，反正还能用 IP 访问
        entries.append(x509.DNSName(ascii_name))
    return entries


# ---------------------------------------------------------------- 读取与校验
def _not_after(cert) -> datetime.datetime:
    value = getattr(cert, "not_valid_after_utc", None)
    if value is None:  # cryptography < 42 只有 naive 的 not_valid_after
        value = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    return value


def inspect_cert(cert_path: str) -> dict | None:
    """读一张 PEM 证书，返回有效期和 SAN；读不出来返回 None。"""
    if not cert_path or not os.path.isfile(cert_path):
        return None
    try:
        from cryptography import x509

        with open(cert_path, "rb") as fp:
            cert = x509.load_pem_x509_certificate(fp.read())
    except Exception:
        return None

    hosts: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        hosts = [str(item.value) for item in san]
    except Exception:
        pass

    not_after = _not_after(cert)
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "cert": cert_path,
        "hosts": hosts,
        "not_after": not_after.astimezone().strftime("%Y-%m-%d %H:%M"),
        "days_left": max(0, (not_after - now).days),
        "expired": not_after <= now,
    }


def load_server_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    """加载并校验证书，返回可以直接给 werkzeug 用的 SSLContext。

    校验不通过一律抛 :class:`CertToolError`，消息里给出下一步该怎么做。
    """
    for path, label in ((cert_path, "证书"), (key_path, "私钥")):
        if not path or not os.path.isfile(path):
            raise CertToolError(
                "%s文件不存在：%s。可以点「生成自签证书」，"
                "或在命令行执行 py -3 scripts/make_cert.py" % (label, path or "（没配置）")
            )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(cert_path, key_path)
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise CertToolError(
            "证书无法加载：%s。请确认证书和私钥是配套的一对，或重新生成。" % exc
        )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


# ---------------------------------------------------------------- 生成
def generate_self_signed(
    cert_path: str,
    key_path: str,
    days: int = MAX_DAYS,
    extra_hosts: Iterable[str] = (),
    force: bool = False,
    common_name: str = "",
) -> dict:
    """生成（或复用）自签证书，返回一份摘要供界面展示。

    ``force=False`` 时如果现有证书还没过期、且 SAN 覆盖了本次要用的所有主机名，
    就直接复用，不重签 —— 免得每次点按钮都换一张证书，浏览器又要重新确认。
    """
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:  # 打包环境一定带 cryptography；源码环境可能没装
        raise CertToolError("缺少 cryptography 库，无法生成证书：%s" % exc)

    days = max(1, min(int(days or MAX_DAYS), MAX_DAYS))
    hosts = local_hosts()
    for item in _split_hosts(extra_hosts):
        if item not in hosts:
            hosts.append(item)
    if not hosts:
        hosts = ["localhost", "127.0.0.1"]

    if not force:
        info = inspect_cert(cert_path)
        if info and not info["expired"] and os.path.isfile(key_path):
            missing = [h for h in hosts if h not in info["hosts"]]
            if not missing:
                return {"created": False, "reused": True, "reason": "现有证书仍在有效期且覆盖当前主机名",
                        "key": key_path, "days_left": info["days_left"], **info}

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, (common_name or hosts[0])[:64]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NetOps Console"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)

    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject).issuer_name(subject)
    builder = builder.public_key(key.public_key())
    builder = builder.serial_number(x509.random_serial_number())
    # 时间往前挪 5 分钟，容忍服务器和浏览器之间的时钟偏差
    try:
        builder = builder.not_valid_before(now - datetime.timedelta(minutes=5))
        builder = builder.not_valid_after(now + datetime.timedelta(days=days))
    except TypeError:  # cryptography < 42 只接受 naive 时间
        naive = now.replace(tzinfo=None)
        builder = builder.not_valid_before(naive - datetime.timedelta(minutes=5))
        builder = builder.not_valid_after(naive + datetime.timedelta(days=days))

    builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
    )
    builder = builder.add_extension(x509.SubjectAlternativeName(_san_entries(hosts)), critical=False)
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
    )
    cert = builder.sign(key, hashes.SHA256())

    try:
        for path in (cert_path, key_path):
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)

        with open(cert_path, "wb") as fp:
            fp.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as fp:
            fp.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ))
    except OSError as exc:
        # 装到 C:\Program Files 下、又没以管理员身份跑时会撞到这里
        raise CertToolError(
            "证书写入失败（%s）：%s。可以换个可写目录（例如数据目录），"
            "或让程序以管理员身份运行后再生成。" % (os.path.dirname(cert_path), exc)
        )
    try:  # 私钥尽量别让别的账号读到（Windows 上这行基本是空操作）
        os.chmod(key_path, 0o600)
    except OSError:
        pass

    info = inspect_cert(cert_path) or {}
    return {
        "created": True,
        "reused": False,
        "reason": "已生成新的自签证书",
        "key": key_path,
        "days": days,
        **info,
    }
