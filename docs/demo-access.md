# Reaching the demo from a PC (WireGuard)

The portal and the dashboard listen on `aisec-lab`'s loopback only, and the dashboard has no sign-in. A WireGuard
tunnel gives one PC a private address next to them; two relays on that private address forward to loopback. Nothing
listens on the public address except WireGuard, which does not answer packets from unknown keys.

```
PC 10.66.66.2 ══ WireGuard (UDP 51820) ══> aisec-lab 10.66.66.1:18089 ─relay─> 127.0.0.1:18089  portal
                                                     10.66.66.1:8091  ─relay─> 127.0.0.1:8091   dashboard
```

## Set up once (about 10 minutes)

| # | Where | Do |
|---|---|---|
| 1 | CloudShell | Give `aisec-lab` a fixed public address and open UDP 51820 (commands below) |
| 2 | WireGuard app on the PC | **Add Tunnel → Add empty tunnel…**, name it `scopegate`. Copy the **Public key** shown at the top. Do not close the window |
| 3 | `aisec-lab` | `cd ~/AI-Security && git fetch -q && git show origin/m8-results:infra/scripts/setup-wireguard.sh > /tmp/setup-wireguard.sh && sudo bash /tmp/setup-wireguard.sh <public key from step 2>` |
| 4 | WireGuard app | Paste the lines the script printed under the `PrivateKey` line, **Save**, **Activate** |
| 5 | Browser | `http://10.66.66.1:18089` and `http://10.66.66.1:8091` (after `start-demo.sh` says READY) |

Step 1, in CloudShell:

```bash
SG=$(aws ec2 describe-instances --instance-ids i-090ad580aeffca4e8 \
  --query 'Reservations[0].Instances[0].SecurityGroups[0].GroupId' --output text)
aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol udp --port 51820 --cidr 0.0.0.0/0
ALLOC=$(aws ec2 allocate-address --query AllocationId --output text)
aws ec2 associate-address --instance-id i-090ad580aeffca4e8 --allocation-id "$ALLOC"
aws ec2 describe-addresses --allocation-ids "$ALLOC" --query 'Addresses[0].PublicIp' --output text
```

The fixed (Elastic) address keeps the tunnel's endpoint valid after the instance is stopped and started. UDP 51820
is open to any source because a home connection's address changes; WireGuard drops anything not signed by the PC's
key.

## Every time

Start the instances, run `start-demo.sh`, click **Activate** in the WireGuard app. Nothing else.

## Undo after the defence

`sudo bash /tmp/setup-wireguard.sh --remove` on `aisec-lab`; in CloudShell remove the UDP 51820 rule
(`aws ec2 revoke-security-group-ingress` with the same arguments) and release the address
(`aws ec2 disassociate-address` / `aws ec2 release-address --allocation-id "$ALLOC"`).
