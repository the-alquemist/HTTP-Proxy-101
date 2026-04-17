# TCP Socket Server - Actividad 1

"""
Author Declaration

Code Author: Joaquín Acosta

Acknowledgements:
- Guidance/Assistance: Ivana Bachmann
- Other contributors: Lady Esquivel
- AI was used for code optimization and debugging, core logic and structure were designed by the author.
"""

import os
import sys
import json
import socket

BLOCKED_IMAGE_URL_PATH = "/miscellaneous/images/sphynx.jpg"
BLOCKED_IMAGE_FILE_PATH = os.path.join(
    os.path.dirname(__file__),
    "miscellaneous",
    "images",
    "sphynx.jpg",
)

with open(BLOCKED_IMAGE_FILE_PATH, "rb") as blocked_image_file:
    img_bytes = blocked_image_file.read()

config = {
    "user": "",
    "blocked": [],
    "forbidden_words": [],
}

# Receives a full HTTP request from a TCP stream, including body bytes if Content-Length is present.
def receive_http_request(connection_socket, buff_size):
    full_message = b""

    # In HTTP, headers end at CRLF CRLF.
    while b"\r\n\r\n" not in full_message:
        recv_message = connection_socket.recv(buff_size)
        if not recv_message:
            return full_message
        full_message += recv_message

    headers_end = full_message.find(b"\r\n\r\n") + 4
    headers_block = full_message[:headers_end]

    content_length = 0
    for line in headers_block.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            try:
                content_length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                content_length = 0
            break

    # If Content-Length exists, keep reading until that many body bytes arrive.
    while len(full_message) - headers_end < content_length:
        recv_message = connection_socket.recv(buff_size)
        if not recv_message:
            break
        full_message += recv_message

    total_expected = headers_end + content_length

    # Debug sizes
    effective_len = min(len(full_message), total_expected)
    start_line_end = full_message.find(b"\r\n")
    start_line_size = start_line_end if start_line_end != -1 else 0
    headers_total_size = max(0, headers_end - 4)
    headers_fields_size = max(0, headers_total_size - (start_line_size + 2 if start_line_end != -1 else 0))
    body_size = max(0, effective_len - headers_end)
    print(
        f"... HTTP sizes -> start line: {start_line_size} bytes, "
        f"headers: {headers_fields_size} bytes, body: {body_size} bytes"
    )

    if len(full_message) > total_expected:
        return full_message[:total_expected]
    return full_message

# Parses raw HTTP bytes into method, path, version, headers, and body.
def parse_HTTP_message(http_message):
    header_block, _, body = http_message.partition(b"\r\n\r\n")
    header_lines = header_block.split(b"\r\n") if header_block else []

    method = b""
    path = b""
    version = b"HTTP/1.1"

    if header_lines:
        request_parts = header_lines[0].split(b" ", 2)
        if len(request_parts) == 3:
            method, path, version = request_parts

    headers = {}
    for raw_header in header_lines[1:]:
        key, sep, value = raw_header.partition(b": ")
        if sep:
            headers[key] = value

    return {
        "method": method,
        "path": path,
        "version": version,
        "headers": headers,
        "body": body,
    }


def normalize_request_path(path_bytes):
    request_path = path_bytes.decode(errors="ignore").strip() or "/"
    request_path_lower = request_path.lower()

    if request_path_lower.startswith("http://") or request_path_lower.startswith("https://"):
        slash_index = request_path.find("/", request_path.find("://") + 3)
        request_path = request_path[slash_index:] if slash_index != -1 else "/"

    return request_path


def is_proxy_blocked_image_request(parsed_http):
    method = parsed_http.get("method", b"").upper()
    if method != b"GET":
        return False

    request_path = normalize_request_path(parsed_http.get("path", b"/"))
    return request_path == BLOCKED_IMAGE_URL_PATH

# Builds an HTTP message from parsed fields; in proxy mode it forwards the request with an extra user header.
def create_http_message(http_formatted, proxy_http=True):
    method = http_formatted.get("method", b"")
    path = http_formatted.get("path", b"")
    version = http_formatted.get("version", b"HTTP/1.1")
    headers = http_formatted.get("headers", {})
    body = http_formatted.get("body", b"")

    if proxy_http:
        request_line = method + b" " + path + b" " + version + b"\r\n"
        header_lines = b"".join(
            key + b": " + value + b"\r\n" for key, value in headers.items()
        )
        user_header = b"X-ElQuePregunta: " + str(config.get("user", "")).encode() + b"\r\n"
        return request_line + header_lines + user_header + b"\r\n" + body

    status_line = version + b" 200 OK\r\n"
    date = b"Date: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
    content_type = b"Content-Type: text/html\r\n"
    response_body = body_html
    content_length = b"Content-Length: " + str(len(response_body)).encode() + b"\r\n"
    last_modified = b"Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
    server = b"Server: tcp-socket-server/1.0\r\n"
    etag = b"ETag: \"abc123\"\r\n"
    accept_ranges = b"Accept-Ranges: bytes\r\n"
    nombre = b"X-ElQuePregunta: " + config["user"].encode() + b"\r\n"
    connection = b"Connection: close\r\n"

    return (
        status_line
        + date
        + content_type
        + content_length
        + last_modified
        + server
        + etag
        + accept_ranges
        + nombre
        + connection
        + b"\r\n"
        + response_body
    )

body_html = (
    b"<html>"
    b"  <head><title>Example</title></head>"
    b"  <body><h1>Hello, World!</h1></body>"
    b"</html>"
)

# Resolves destination host/port from the Host header and checks whether the request matches blocked rules.
def get_non_banned_target_server_from_host_header(http_message):
    parsed_http = parse_HTTP_message(http_message)
    host_header = parsed_http.get("headers", {}).get(b"Host", b"")
    host_text = host_header.decode().strip()
    request_path = normalize_request_path(parsed_http.get("path", b"/"))
    request_path_lower = request_path.lower()

    if not host_text:
        return None, None, False, parsed_http

    host = host_text
    port = 80
    if ":" in host_text:
        host_candidate, port_text = host_text.rsplit(":", 1)
        if port_text.isdigit():
            host = host_candidate
            port = int(port_text)

    host_lower = host.strip().lower()

    for blocked_entry in config.get("blocked", []):
        if not isinstance(blocked_entry, str):
            continue

        blocked_value = blocked_entry.strip().lower()
        if not blocked_value:
            continue

        if "://" in blocked_value:
            blocked_value = blocked_value.split("://", 1)[1]

        blocked_host, blocked_path = (blocked_value.split("/", 1) + [""])[:2]
        blocked_path = "/" + blocked_path if blocked_path else ""

        if ":" in blocked_host:
            blocked_host = blocked_host.rsplit(":", 1)[0]

        if not blocked_host or host_lower != blocked_host:
            continue

        # Host-only entry blocks entire host.
        if not blocked_path or blocked_path == "/":
            return None, None, True, parsed_http

        # Path entry blocks only that path and subpaths.
        blocked_path_lower = blocked_path.lower()
        if request_path_lower == blocked_path_lower or request_path_lower.startswith(blocked_path_lower + "/"):
            return None, None, True, parsed_http

    return host, port, False, parsed_http

# Creates a static HTTP 403 response with a small HTML page for blocked requests.
def create_blocked_response(image_src=BLOCKED_IMAGE_URL_PATH):
        blocked_html = f"""<!doctype html>
<html>
    <head>
        <meta charset=\"utf-8\">
        <title>Blocked</title>
    </head>
    <body style=\"font-family: sans-serif; margin: 2rem;\">
        <h1>Access blocked</h1>
        <p>This request was blocked by the proxy policy.</p>
        <img src=\"{image_src}\" alt=\"Blocked\" style=\"max-width: 420px; width: 100%; height: auto;\">
    </body>
</html>""".encode("utf-8")

        return (
                b"HTTP/1.1 403 Forbidden\r\n"
                + b"Content-Type: text/html; charset=utf-8\r\n"
                + b"Content-Length: " + str(len(blocked_html)).encode() + b"\r\n"
                + b"Connection: close\r\n\r\n"
                + blocked_html
        )


def create_blocked_image_response():
    return (
        b"HTTP/1.1 200 OK\r\n"
        + b"Content-Type: image/jpeg\r\n"
        + b"Content-Length: " + str(len(img_bytes)).encode() + b"\r\n"
        + b"Connection: close\r\n\r\n"
        + img_bytes
    )

# Rewrites response body text using forbidden word mappings and updates Content-Length accordingly.
def filter_response_body(http_response_bytes):
    header, sep, body = http_response_bytes.partition(b"\r\n\r\n")
    if not sep:
        return http_response_bytes

    text = body.decode("utf-8", errors="ignore")
    for mapping in config.get("forbidden_words", []):
        for forbidden, replacement in mapping.items():
            text = text.replace(forbidden, replacement)

    new_body = text.encode("utf-8")

    header_lines = header.split(b"\r\n")
    rebuilt = []
    has_content_length = False

    for line in header_lines:
        if line.lower().startswith(b"content-length:"):
            rebuilt.append(b"Content-Length: " + str(len(new_body)).encode())
            has_content_length = True
        else:
            rebuilt.append(line)

    if not has_content_length:
        rebuilt.append(b"Content-Length: " + str(len(new_body)).encode())

    return b"\r\n".join(rebuilt) + b"\r\n\r\n" + new_body

# Loads JSON proxy configuration from disk and exits with an error if the file does not exist.
def load_config(config_file):
    if not os.path.isfile(config_file):
        print(f"Error: Config file '{config_file}' not found")
        sys.exit(1)

    with open(config_file, 'r') as f:
        config = json.load(f)
    return config

if __name__ == "__main__":
    usage_text = "Usage: python tcp_socket_server_a3.py [config_path] [--proxy] [--ip <ip>] [--port <port>] [--buffsize <size>]"

    config_path = None
    proxy_http_flag = False

    bind_ip = None
    bind_port = None
    buff_size = 50

    index = 1

    if index < len(sys.argv) and not sys.argv[index].startswith("--"):
        config_path = sys.argv[index]
        index += 1

    while index < len(sys.argv):
        arg = sys.argv[index]

        if arg == "--proxy":
            proxy_http_flag = True
            index += 1
            continue

        if arg == "--ip":
            if index + 1 >= len(sys.argv):
                print("Error: --ip needs a value")
                sys.exit(1)
            bind_ip = sys.argv[index + 1]
            index += 2
            continue

        if arg == "--port":
            if index + 1 >= len(sys.argv):
                print("Error: --port needs a value")
                sys.exit(1)

            try:
                bind_port = int(sys.argv[index + 1])
            except ValueError:
                print("Error: --port needs to be an integer")
                sys.exit(1)

            if bind_port < 1 or bind_port > 65535:
                print("Error: --port needs to be between 1 and 65535")
                sys.exit(1)

            index += 2
            continue

        if arg == "--buffsize":
            if index + 1 >= len(sys.argv):
                print("Error: --buffsize needs a value")
                sys.exit(1)

            try:
                buff_size = int(sys.argv[index + 1])
            except ValueError:
                print("Error: --buffsize needs to be an integer")
                sys.exit(1)

            if buff_size < 1:
                print("Error: --buffsize needs to be greater than 0")
                sys.exit(1)

            index += 2
            continue

        print(usage_text)
        sys.exit(1)

    if bind_ip is None:
        print("Error: --ip is required")
        print(usage_text)
        sys.exit(1)

    if bind_port is None:
        print("Error: --port is required")
        print(usage_text)
        sys.exit(1)

    if proxy_http_flag and config_path is None:
        print("Error: config_path is required when using --proxy")
        print(usage_text)
        sys.exit(1)

    if config_path is not None:
        config = load_config(config_path)

    UPSTREAM_TIMEOUT_SECONDS = 1

    proxy_bind_address = (bind_ip, bind_port)

    print("... Creando socket - Proxy")
    proxy_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    proxy_socket.bind(proxy_bind_address)

    proxy_socket.listen(3)

    print("... Esperando clientes")
    client_socket = None
    client_address = None
    target_server_socket = None

    while True:
        try:
            client_socket, client_address = proxy_socket.accept()
            print(f"... Conexión aceptada desde {client_address}\n")

            try:
                print(f"... Recibiendo solicitud HTTP del cliente con buffsize {buff_size}\n")
                client_request_bytes = receive_http_request(client_socket, buff_size)
                print(f"Se ha recibido el siguiente mensaje:\n{client_request_bytes.decode(errors='ignore')}\n")

                if proxy_http_flag:
                    # Proxy mode: block, forward, then filter upstream response.
                    target_server_host, target_server_port, is_blocked, parsed_http = get_non_banned_target_server_from_host_header(client_request_bytes)
                    if is_proxy_blocked_image_request(parsed_http):
                        response_message = create_blocked_image_response()
                        client_socket.send(response_message)
                        print(f"... Solicitud de imagen bloqueada detectada. Enviando imagen local desde proxy.\n")
                    elif is_blocked:
                        response_message = create_blocked_response()
                        client_socket.send(response_message)
                        print(f"... Solicitud bloqueada por política de proxy. Enviando respuesta de bloqueo al cliente.\n")
                    elif target_server_host is None:
                        response_message = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nMissing Host header"
                        client_socket.send(response_message)
                        print(f"... Solicitud con Host header inválido. Enviando respuesta de error al cliente.\n")
                    else:
                        target_server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        try:
                            target_server_socket.settimeout(UPSTREAM_TIMEOUT_SECONDS)
                            target_server_socket.connect((target_server_host, target_server_port))
                            client_request_modified_bytes = create_http_message(parsed_http, proxy_http=True)
                            target_server_socket.send(client_request_modified_bytes)
                            print(f"... Enviando solicitud al servidor destino {target_server_host}:{target_server_port}\n")

                            response_parts = []
                            while True:
                                try:
                                    response_message = target_server_socket.recv(buff_size)
                                except socket.timeout:
                                    break
                                if not response_message:
                                    break
                                response_parts.append(response_message)

                            full_response = b"".join(response_parts)
                            filtered_response = filter_response_body(full_response)
                            client_socket.send(filtered_response)
                            print(f"... Reenviando respuesta filtrada al cliente:\n{filtered_response.decode()}\n")
                        finally:
                            target_server_socket.close()
                            target_server_socket = None
                            print(f"... Conexión con servidor destino {target_server_host}:{target_server_port} cerrada.\n")
                else:
                    parsed_http = parse_HTTP_message(client_request_bytes)
                    response_message = create_http_message(parsed_http, proxy_http=False)
                    client_socket.send(response_message)
                    print(f"... Respuesta enviada al cliente:\n{response_message.decode()}\n")
            finally:
                client_socket.close()
                print(f"... Conexión con {client_address} ha sido cerrada\n")
                client_socket = None
                client_address = None

            print("... Solicitud procesada. Esperando nuevas conexiones.\n")
        except KeyboardInterrupt:
            print("... Interrupción recibida (Ctrl+C).\n")
            if target_server_socket is not None:
                target_server_socket.close()
                print("... Socket del servidor destino cerrado correctamente.\n")
            if client_socket is not None:
                client_socket.close()
                print("... Socket del cliente cerrado correctamente.\n")
            proxy_socket.close()
            print("... Socket del proxy cerrado correctamente.\n")
            sys.exit(0)