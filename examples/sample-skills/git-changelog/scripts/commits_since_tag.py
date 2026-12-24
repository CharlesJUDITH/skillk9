import subprocess

tag = subprocess.run(["git", "describe", "--tags", "--abbrev=0"],
                     capture_output=True, text=True).stdout.strip()
log = subprocess.run(["git", "log", "--oneline", f"{tag}..HEAD" if tag else "HEAD"],
                     capture_output=True, text=True).stdout
print(log)
