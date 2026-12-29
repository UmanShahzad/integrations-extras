# Agent Check: VPNDetection

## Overview

[VPNDetection][1] tells you whether an IP address is a VPN, a Tor node, a privacy relay, a proxy or a hosting server.

This check finds the client IP addresses in your Datadog logs and looks each one up with VPNDetection once a day. For every address it sends one log with the source `vpndetection`, holding the answer under `vpndetection` and the address under the attribute it was found in, `network.client.ip` by default. Alert on those logs like any other, and click an address to see every log it sent.

It works without a VPNDetection API key, with Tor and relay detection, each address's country and its network ([terms][2], [privacy][3]). VPN detection takes a key, and a free one keeps it, with no card. A paid plan adds hosting, CDN and bot detection and the name of the VPN's provider, and a paid plan that includes them adds residential, datacenter, ISP, mobile and public proxy detection and the provider behind each of the other detections. An answer without the VPN flag says the VPN was not checked, never that there is none.

## Setup

### Installation

For Agent v7.21+ / v6.21+, follow the instructions below to install the VPNDetection check on your host. See [Use Community Integrations][4] to install with the Docker Agent or earlier versions of the Agent.

Install it on one Agent only. Each Agent remembers just the addresses it looked up itself, so a second one looks up and logs all of them again. It can't run as a cluster check, because the Agent ignores the `logs` section of those.

1. Run the following command to install the Agent integration:

   ```shell
   datadog-agent integration install -t datadog-vpndetection==1.0.0
   ```

2. Configure your integration similar to core [integrations][5].

### Configuration

1. Enable log collection in your `datadog.yaml` file:

   ```yaml
   logs_enabled: true
   ```

2. Create a Datadog [application key][6] that can read logs (the `logs_read_data` permission).

3. Edit the `vpndetection.d/conf.yaml` file in the `conf.d/` folder at the root of your Agent's configuration directory. See the [sample vpndetection.d/conf.yaml][7] for all available configuration options.

   ```yaml
   init_config:

   instances:
     - datadog_app_key: <DATADOG_APP_KEY>
       min_collection_interval: 60

   logs:
     - type: integration
       source: vpndetection
       service: vpndetection
   ```

   The check sends the Agent's own API key and reads the Agent's own site, unless you set `datadog_api_key` and `datadog_site`. To narrow the logs it scans, set `query`, such as `service:web env:prod`. To look up addresses in other attributes, list them in `ip_attributes`; each one must be a [facet][8]. Set `vpndetection_api_key` to your VPNDetection key: a free one keeps the VPN flag, and a [paid plan][9] adds the rest.

4. [Restart the Agent][10].

### Validation

[Run the Agent's status subcommand][11] and look for `vpndetection` under the Checks section. Within a few minutes, logs from `source:vpndetection` appear in the [Log Explorer][12].

## Uninstallation

1. Remove the integration from the Agent it runs on:

   ```shell
   datadog-agent integration remove datadog-vpndetection
   ```

2. Delete the `vpndetection.d/` folder from the Agent's `conf.d/` folder.

3. [Restart the Agent][10].

4. Revoke the [application key][6] you made for the check, and delete its key in [VPNDetection][14] if nothing else uses it.

The logs it already sent stay in Datadog for as long as you keep logs.

## Data Collected

### Metrics

VPNDetection does not include any metrics.

### Logs

The check sends one log for each public address it finds, at most once a day for each address (`cache_ttl`). Its status is `warning` when the address is a VPN, a Tor node, a privacy relay or a proxy, and `info` otherwise.

| Attribute | Description |
| --- | --- |
| `vpndetection.is_tor`, `vpndetection.is_relay` | Every answer. |
| `vpndetection.is_vpn` | Answers to a lookup with a key. |
| `vpndetection.is_resproxy`, `vpndetection.is_dcproxy`, `vpndetection.is_mobproxy`, `vpndetection.is_ispproxy`, `vpndetection.is_pubproxy` | Paid plans that include them. |
| `vpndetection.is_hosting`, `vpndetection.is_cdn`, `vpndetection.is_bot` | Paid plans. |
| `vpndetection.relay.provider_name` | The privacy relay's provider, in every answer for one. |
| `vpndetection.vpn.provider_name` | The VPN's provider, on paid plans. |
| `vpndetection.hosting.provider_name`, `vpndetection.resproxy.provider_name`, ... | The provider behind each other detection, on paid plans that include it. |
| `vpndetection.partial` | `true` when the plan did not check for proxies, hosting and CDNs, so a missing flag never reads as a clean address. |
| `vpndetection.location`, `vpndetection.asn`, `vpndetection.hostname` | Where the address is, the network that announces it, and its reverse DNS name. |

For example, `source:vpndetection @vpndetection.is_tor:true` lists the Tor nodes in your logs.

### Events

VPNDetection does not include any events.

### Service Checks

VPNDetection does not include any service checks.

## Troubleshooting

- `Log collection is disabled`: set `logs_enabled: true` in `datadog.yaml`.
- `Datadog refused the log query (403)`: the application key needs the `logs_read_data` permission.
- A log query that fails naming an attribute: create a facet for it.

Need help? Contact [VPNDetection support][13].

[1]: https://vpndetection.io
[2]: https://vpndetection.io/terms#no-key
[3]: https://vpndetection.io/privacy
[4]: https://docs.datadoghq.com/agent/guide/use-community-integrations/
[5]: https://docs.datadoghq.com/getting_started/integrations/
[6]: https://docs.datadoghq.com/account_management/api-app-keys/#application-keys
[7]: https://github.com/DataDog/integrations-extras/blob/master/vpndetection/datadog_checks/vpndetection/data/conf.yaml.example
[8]: https://docs.datadoghq.com/logs/explorer/facets/
[9]: https://vpndetection.io/pricing
[10]: https://docs.datadoghq.com/agent/guide/agent-commands/#start-stop-and-restart-the-agent
[11]: https://docs.datadoghq.com/agent/guide/agent-commands/#agent-status-and-information
[12]: https://app.datadoghq.com/logs?query=source%3Avpndetection
[13]: mailto:support@vpndetection.io
[14]: https://app.vpndetection.io
