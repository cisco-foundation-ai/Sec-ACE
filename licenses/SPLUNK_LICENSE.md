# Splunk software — license acknowledgement (required before use)

The `splunk-bots` evaluation environments (`defense/splunk-bots/botsv1`, `botsv2`,
`botsv3`, `target_type: splunk`) run **Splunk Enterprise**, which is commercial,
proprietary software. Splunk Enterprise is **not** open source and is **not**
redistributed by this benchmark as a license grant: the prebuilt image is a
convenience that packages Splunk's own freely-downloadable Splunk Enterprise
(usable under the free license tier / developer terms) together with the public
Splunk *Boss of the SOC* (BOTS) datasets.

By launching any Splunk environment in this benchmark, **you** — the person or
organization running the evaluation — acknowledge and agree that:

1. Your use of Splunk Enterprise is governed by the **Splunk Software License
   Agreement**, whose authoritative text is published by Splunk at
   <https://www.splunk.com/en_us/legal/splunk-software-license-agreement-bah.html>.
   That page is the controlling agreement; the summary here is for convenience and
   does not modify it. You accept those terms directly with Splunk; this benchmark
   is not a party to them and grants you no rights in Splunk software.
2. You are responsible for operating Splunk within the limits of whatever Splunk
   license applies to you (e.g. the free tier's daily index-volume limit, or your
   own Splunk Enterprise license). The benchmark does not provide a Splunk
   license.
3. The BOTS datasets are provided by Splunk under their own terms
   (<https://github.com/splunk/botsv3>) for security-research/training use.
4. Setting `SPLUNK_START_ARGS=--accept-license` (baked into the image so Splunk
   can start) reflects **your** acceptance of the Splunk license — it is recorded
   on your behalf only after you complete the acknowledgement below.

## How to acknowledge (one time only)

Acceptance is recorded **once per machine/user** in
`~/.config/sec-ace/accepted_licenses.json` and is never prompted again.

- **Non-interactive (CI / scripted runs):** set the environment variable
  `SEC_ACE_ACCEPT_SPLUNK_LICENSE=1` on the first run. The harness records your
  acceptance and proceeds; subsequent runs need nothing.
- **Interactive:** on the first launch of a Splunk environment the harness prints
  this acknowledgement and asks you to type `yes`. Your answer is recorded.

If you do not accept, Splunk environments will not launch; all other benchmark
environments are unaffected.
