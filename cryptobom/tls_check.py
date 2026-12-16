import ssl, socket, argparse, json
p=argparse.ArgumentParser(); p.add_argument('--port',type=int,default=8443); a=p.parse_args()
ctx=ssl.create_default_context(cafile='lab-cert.pem')
with socket.create_connection(('localhost',a.port),timeout=5) as sock:
    with ctx.wrap_socket(sock,server_hostname='localhost') as tls:
        print(json.dumps({'version':tls.version(),'cipher':tls.cipher(),'certificate':tls.getpeercert()},indent=2))
