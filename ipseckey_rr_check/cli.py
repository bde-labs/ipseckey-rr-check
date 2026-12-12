import os
import sys


def number(value, maximum):
    return 1 <= len(value) <= 3 and all('0' <= c <= '9' for c in value) and int(value) <= maximum


def ipv4(value):
    parts = value.split('.')
    return len(parts) == 4 and all(number(part, 255) for part in parts)


def ipv6(value):
    if '.' in value:
        if ':' not in value:
            return False
        head, tail = value.rsplit(':', 1)
        if not ipv4(tail):
            return False
        if head.endswith(':'):
            head += ':'
        required = 6
    else:
        head = value
        required = 8
    if '::' in head:
        if head.count('::') != 1:
            return False
        left, right = head.split('::')
        parts = (left.split(':') if left else []) + (right.split(':') if right else [])
        if len(parts) >= required:
            return False
    else:
        parts = head.split(':')
        if len(parts) != required:
            return False
    return all(1 <= len(part) <= 4 and all(c in '0123456789abcdefABCDEF' for c in part) for part in parts)


def name(value):
    if not value.endswith('.') or value == '.':
        return False
    letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'
    digits = '0123456789'
    for label in value[:-1].split('.'):
        if not 1 <= len(label) <= 63 or label[0] not in letters or label[-1] not in letters + digits:
            return False
        if any(c not in letters + digits + '-' for c in label):
            return False
    return True


def key_valid(value):
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    if not value or len(value) % 4:
        return False
    unpadded = value.rstrip('=')
    padding = len(value) - len(unpadded)
    if padding > 2 or any(c not in alphabet for c in unpadded):
        return False
    if padding and (not unpadded or alphabet.index(unpadded[-1]) % (16 if padding == 2 else 4)):
        return False
    return True


def check_bytes(data):
    def error(code):
        return 1, ['error ' + code]

    if len(data) > 4096:
        return error('too-long')
    if b'\0' in data:
        return error('bad-encoding')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return error('bad-encoding')
    if text.startswith('\ufeff') or '(' in text or ')' in text:
        return error('bad-shape')
    if text.endswith('\n'):
        text = text[:-1]
        if text.endswith('\r'):
            text = text[:-1]
    if '\n' in text or '\r' in text:
        return error('bad-shape')
    tokens = [token for token in text.replace('\t', ' ').split(' ') if token]
    if tokens and tokens[0].isascii() and tokens[0].lower() == 'ipseckey':
        tokens.pop(0)
    if len(tokens) < 4:
        return error('bad-shape')
    precedence, gateway_type, algorithm, gateway = tokens[:4]
    if not number(precedence, 255):
        return error('bad-precedence')
    if not number(gateway_type, 3):
        return error('bad-gateway-type')
    if not number(algorithm, 4):
        return error('bad-algorithm')
    kind = int(gateway_type)
    if not (gateway == '.' if kind == 0 else ipv4(gateway) if kind == 1 else ipv6(gateway) if kind == 2 else name(gateway)):
        return error('bad-gateway')
    keys = tokens[4:]
    if (int(algorithm) == 0 and keys) or (int(algorithm) != 0 and keys and not key_valid(''.join(keys))):
        return error('bad-key')
    return 0, []


def main():
    if len(sys.argv) != 2:
        print('usage', file=sys.stderr)
        return 2
    fd = None
    try:
        fd = os.open(sys.argv[1], os.O_RDONLY)
        chunks = []
        remaining = 4097
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        print('unreadable', file=sys.stderr)
        return 2
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    code, lines = check_bytes(b''.join(chunks))
    for line in lines:
        print(line)
    return code


if __name__ == '__main__':
    sys.exit(main())
