# Messagerie chiffrée

Board :

![alt text](./docs/images/image.png)

```
docker compose build

docker network rm pqnet 2>$null
docker network create pqnet

docker run -d --name mqr --network pqnet -e ROLE=repondeur -e PORT=5555 messagerie-chiffree-repondeur python test_unique.py

Start-Sleep -Seconds 3

docker run --rm --name mqi --network pqnet -e ROLE=initiateur -e PEER_HOST=mqr -e PORT=5555 messagerie-chiffree-initiateur python test_unique.py

docker logs mqr

docker rm -f mqr
docker network rm pqnet
````