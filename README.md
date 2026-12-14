# magpie-privyx

Use Privyx as a local masking model in Magpie. The plugin sends detections to Magpie over `pf-serve`. Magpie applies its own privacy settings and rules, masks requests, restores responses, and connects agents to their configured providers.

## Install from a local folder

Python 3.12 or newer and Magpie with `magpie.privacyModels` support are required. The initial verification target is Magpie v0.1.6445 on Linux. The launcher uses POSIX `sh` and is intended for Linux and macOS.

From the plugin folder, create a dedicated virtual environment and install the pinned packages. Use the same `XDG_DATA_HOME` as the Magpie process, or leave it unset in both environments.

```sh
plugin_dir=$(pwd -P)
venv_dir="${XDG_DATA_HOME:-$HOME/.local/share}/magpie-privyx/venv"
python3.12 -m venv "$venv_dir"
"$venv_dir/bin/python" -m pip install --only-binary=:all: -r requirements.txt
magpie plugin add "$plugin_dir"
```

Save a Privyx YAML file in a location you control. Start from [the example YAML](examples/privyx.yaml) to add custom `PERSON` and `ADDRESS` terms. In **Plugins → Installed → Privyx → Options**, save the following with your file's absolute path. The CLI equivalent is `magpie plugin options "$plugin_dir" '<json>'`.

```json
{
  "models": [{"id": "default", "name": "Privyx", "path": "/absolute/path/privyx.yaml", "revision": "1"}]
}
```

Enable **Mask secrets** or **Mask personal data** and select **Privyx** under **Settings → Privacy → Find with a local model**. The two switches govern different labels. Enable both to exercise all supported mappings. To check the Python installation and YAML before selecting it, run the launcher with the same absolute path and stdin closed. A successful startup prints a JSON line with `"device":"CPU"`.

```sh
./bin/magpie-privyx /absolute/path/privyx.yaml </dev/null
```

## Config and coverage

- The plugin runs Privyx's regex detectors and the built-in `default` or `strict` policy. It supports YAML includes, custom terms, patterns and regex options. Each model entry can use a different file. The helper uses a clean environment and rejects secret references in detector and policy options. Use literal config values and explicit paths to files.
- Magpie checks the metadata of the selected YAML. After changing any part of the effective config, increase the model entry's `revision` in Options. This includes edits to included files or a replacement Python environment. Magpie can keep token mappings it already issued for ongoing conversations.
- The helper emits labels for people, addresses, email, phones, credentials, payment/account numbers and formatted NPWP candidates. Magpie may trim spans, relabel overlapping rule hits, or discard model detections. The mock provider received reserved example email addresses and plain NPWP values as written. Other inputs that can pass through include short passwords and text that resembles a product name or code. The plugin skips NIK, organization and project labels.
- If Magpie cannot use the plugin or detection exceeds its deadline, it can send requests using built-in rules alone. A helper error can also cause a request to return 503 when the model is explicitly enabled. A successful request gives no guarantee that Privyx inspected every field. Routing options and selected field types also affect masking.
- The helper processes text locally, writes no prompt or config contents to its logs, and performs no runtime downloads or telemetry. It copies only detector and policy settings into its Privyx engine. Magpie manages token mappings and keeps its own model cache with text hashes, categories and offsets.

## Verify with a mock provider

Run the tests with the dedicated Python environment. The gateway suite launches the binary in `MAGPIE_BIN` with a temporary configuration and loopback providers. It uses synthetic requests and verifies both the outbound body and the restored response.

```sh
MAGPIE_BIN=/absolute/path/to/magpie "$venv_dir/bin/python" -B -m unittest discover -s tests -v
```

The loopback benchmark compares Privyx standalone, Magpie's built-in rules, and Magpie with the plugin. It reports time to the mock provider, time to the first SSE event, and process memory on Linux.

```sh
MAGPIE_BIN=/absolute/path/to/magpie "$venv_dir/bin/python" -B tests/benchmark_gateway.py --samples 100
```
