import json, time

LOG = "/opt/zeek/logs/current/conn.log"

def follow(path=LOG):
    with open(path) as f:
        f.seek(0, 2)                       # start at the end of the file
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    for rec in follow():
        print(rec.get("id.orig_h"), "->", rec.get("id.resp_h"),
              rec.get("id.resp_p"), rec.get("proto"),
              rec.get("duration"), rec.get("history"))