#!/usr/bin/env python3
"""Test a preconfigured SSH host and its actual SOCKS5 HTTPS egress."""
import argparse
import ipaddress
import json
import re
import socket
import subprocess as sp
import time


def probe(name, country):
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name):
        raise ValueError('Укажите псевдоним Host из SSH-конфига.')
    with socket.socket() as local:
        local.bind(('127.0.0.1', 0))
        address = '127.0.0.1:' + str(local.getsockname()[1])
    cmd = ['ssh', '-N', '-T', '-S', 'none', '-D', address, '-oBatchMode=yes',
           '-oStrictHostKeyChecking=yes', '-oExitOnForwardFailure=yes',
           '-oConnectTimeout=12', '-oPermitLocalCommand=no', name]
    proc = sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.DEVNULL)
    try:
        curl = ['curl', '-q', '--proxy', 'socks5h://' + address, '--noproxy', '',
                '--proto', '=https', '--fail', '--silent', '--max-time', '12']
        limit = time.monotonic() + 18
        while True:
            if proc.poll() is not None:
                raise RuntimeError('SSH закрылся. Проверьте адрес, порт, ключи и known_hosts.')
            try:
                with socket.create_connection(('127.0.0.1', int(address.split(':')[1])), .4) as s:
                    s.sendall(b'\x05\x01\x00')
                    if s.recv(2) == b'\x05\x00':
                        break
            except OSError:
                pass
            if time.monotonic() >= limit:
                raise RuntimeError('Нет ответа SOCKS5.')
            time.sleep(.15)
        for url, field in [('https://api.country.is/', 'country'),
                           ('https://ipinfo.io/json', 'country'),
                           ('https://ipwho.is/', 'country_code')]:
            try:
                doc = json.loads(sp.check_output(curl + [url], timeout=15))
                ip = ipaddress.ip_address(doc['ip'])
                actual = str(doc[field]).upper()
                if ip.is_global and re.fullmatch('[A-Z]{2}', actual):
                    break
            except (KeyError, TypeError, ValueError, sp.SubprocessError):
                continue
        else:
            raise RuntimeError('Не удалось определить IP и страну через SSH.')
        if actual != country:
            raise RuntimeError(f'Страна выхода {actual}, ожидалась {country}.')
        key = sp.check_output(curl + ['https://downloads.claude.ai/claude-desktop/key.asc'],
                              timeout=15)
        if not key.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----'):
            raise RuntimeError('Сервер загрузки не вернул ожидаемый публичный ключ.')
        if proc.poll() is not None:
            raise RuntimeError('Соединение SSH прервалось.')
        print(f'OK · {name} · {ip} · {actual} · HTTPS через SSH работает')
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', help='Host from OpenSSH config, e.g. work-us')
    parser.add_argument('country', type=str.upper, choices=['US', 'AE'])
    args = parser.parse_args()
    try:
        probe(args.host, args.country)
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        parser.exit(1, f'Ошибка проверки SSH: {exc}\n')
