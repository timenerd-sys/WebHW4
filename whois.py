import ipaddress
import re
import socket

IANA = 'whois.iana.org'
AS_FIELD = re.compile(r'^(?:origin|originas|aut-num):\s*(AS\d+)', re.I | re.M)
REFER_FIELD = re.compile(r'^(?:refer|referralserver):\s*(?:whois://)?([\w.-]+)\s*$', re.I | re.M)


class Whois:
    def __init__(self, timeout: float):
        self.timeout: float = timeout

    def ask(self, server: str, query: str) -> str:
        s = socket.create_connection((server, 43), timeout=self.timeout)
        try:
            s.sendall(query.encode() + b'\r\n')
            answer = b''
            part = s.recv(4096)
            while part:
                answer += part
                part = s.recv(4096)
        finally:
            s.close()
        return answer.decode(errors='replace')

    def find_as(self, ip: str) -> str:
        if not ipaddress.ip_address(ip).is_global:
            return '-'

        server = IANA
        try:
            for _ in range(3): # IANA -> регистратор -> перенаправление
                query = f'n + {ip}' if server == 'whois.arin.net' else ip
                answer = self.ask(server, query)
                numbers = AS_FIELD.findall(answer)
                if len(numbers) > 0:
                    return numbers[-1].upper() # последняя сеть самая узкая

                refer = REFER_FIELD.search(answer)
                if refer is None:
                    return '-'
                server = refer.group(1)
        except OSError:
            return '-'
        return '-'
