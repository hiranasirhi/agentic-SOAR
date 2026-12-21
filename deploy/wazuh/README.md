# Wazuh manager setup for PROTEGO

Two things go on the Wazuh manager VM: the detection rules and the push integration.

## 1. Detection rules

`local_rules.xml` holds the custom rules (ids 100200 to 100750) for the 12
evaluation scenarios. The detection engine maps the same ids in
`services/detection-engine/mitre_rules.json`.

```bash
sudo cp local_rules.xml /var/ossec/etc/rules/protego_rules.xml
sudo chown wazuh:wazuh /var/ossec/etc/rules/protego_rules.xml
sudo systemctl restart wazuh-manager
```

Check each rule with `sudo /var/ossec/bin/wazuh-logtest` before an evaluation
run. Field names differ between Wazuh releases. The Windows rules need Sysmon on
the Windows victim, forwarded by the Wazuh agent.

## 2. Push integration (lower MTTD)

Without it, PROTEGO reads the indexer every `WAZUH_POLL_INTERVAL` seconds
(default 2). With it, each alert reaches Kafka as soon as Wazuh raises it.

1. In PROTEGO's `.env`, set a long random `INGEST_TOKEN`. Set `INGEST_BIND` to the
   host-only address the manager can reach (usually `192.168.56.1`). Then run
   `docker compose up -d wazuh-poller`.
2. On the manager:
   ```bash
   sudo cp custom-protego custom-protego.py /var/ossec/integrations/
   sudo chown root:wazuh /var/ossec/integrations/custom-protego*
   sudo chmod 750 /var/ossec/integrations/custom-protego*
   ```
3. Add the block from `ossec-integration.xml` to `/var/ossec/etc/ossec.conf`, with
   your token and host address. Then run `sudo systemctl restart wazuh-manager`.
4. Check it from the manager:
   `curl http://192.168.56.1:8090/health` should show `"push_enabled": true`.
   The `pushed` counter goes up as alerts arrive.

The poller keeps running as a safety net. An alert sent by both paths is
published only once.

## 3. Clock synchronisation

MTTD compares the victim's alert time with the PROTEGO host's clock. Run NTP or
chrony on every VM against the host (or one common server) before measuring.
