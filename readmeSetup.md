# THIQA 5G simulation: setup

A small simulated 5G operator, used to perform a real SIM swap: the same phone
number moves from Amira's SIM to a thief's SIM.

## What you need

- Linux on a PC (x86_64), with a few GB of free space
- Git, Docker and Docker Compose:

```bash
sudo apt update
sudo apt install -y git docker.io docker-compose-v2
```

If Docker is already installed, skip the second command.

## 1. Download

```bash
git clone -b blinta/cellularNetwork https://github.com/FediJlassi/thiqa.git thiqa-5g
cd thiqa-5g/docker_open5gs
for i in docker_open5gs docker_ueransim; do
  sudo docker pull ghcr.io/herlesupreeth/$i:master
  sudo docker tag ghcr.io/herlesupreeth/$i:master $i
done
```

Run all the next steps from this `docker_open5gs` folder.

## 2. Start the operator

```bash
sudo modprobe sctp
sudo docker compose -f sa-deploy.yaml up -d mongo webui nrf scp ausf udr udm smf upf amf pcf bsf nssf
sleep 20
sudo docker ps --format "table {{.Names}}\t{{.Status}}"
```

You should see 13 containers, all `Up`.

## 3. Connect Amira's phone

```bash
sudo docker exec -i mongo mongoimport -d open5gs -c subscribers --jsonArray --drop < ../amira.json
sudo docker compose -f nr-gnb.yaml up -d
sleep 5
sudo docker compose -f nr-ue.yaml up -d
sleep 10
sudo docker logs --tail 15 nr_ue
```

You should see `PDU Session establishment is successful`.
A warning about "orphan containers" is normal. Don't use `--remove-orphans`.

## 4. Do the SIM swap

```bash
sudo docker exec -i mongo mongoimport -d open5gs -c subscribers --jsonArray --drop < ../thief.json
sudo docker compose -f nr-ue-thief.yaml up -d
sudo docker restart nr_ue
sleep 10
sudo docker logs --tail 15 nr_ue_thief
sudo docker logs --tail 15 nr_ue
```

The thief's phone should be `successful`, and Amira's should be refused.

| | Phone number | IMSI (identity of the SIM) |
|---|---|---|
| Before: Amira | 21620000001 | 001011234567895 |
| After: thief | 21620000001 | 001019999999999 |

Same number, new IMSI: this is what THIQA detects.

## Start the demo again

```bash
sudo docker rm -f nr_ue_thief
sudo docker exec -i mongo mongoimport -d open5gs -c subscribers --jsonArray --drop < ../amira.json
sudo docker restart nr_ue
```

## Stop everything

```bash
in the docker_open5gs directory 
sudo docker stop nr_ue nr_ue_thief nr_gnb
sudo docker compose -f sa-deploy.yaml stop
```

## Good to know

- Admin page: http://localhost:9999 (login `admin`, password `1423`). Only your own computer can open it.
- `--drop` replaces all the SIMs in this simulation's database.
- If something fails, read the container's log, for example `sudo docker logs --tail 30 amf`.
- For demos only. All SIM data and keys are fictional or public test values. Some containers run in privileged mode, so don't expose this to a network.

## Credits

The 5G network comes from [docker_open5gs](https://github.com/herlesupreeth/docker_open5gs)
by Supreeth Herle (BSD 2-Clause licence, see `docker_open5gs/LICENSE`), which uses Open5GS and UERANSIM.
Our additions: `nr-ue-thief.yaml`, `amira.json`, `thief.json`, and an admin page limited to your own computer.
