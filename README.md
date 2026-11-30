# espressif-nxblock

espressif-nxblock is a tool that you can flash on your ESP32, it connects to your existing Wi-Fi connection, blocks all Nintendo-related domains & ip addresses, before broadcasting a Wi-Fi connection that is safe for your Switch/Switch2 to connect to.

---

## Why?

**This is useful** when you want to prevent your Switch from updating, getting banned on a modded switch, or just cutting off communications with Nintendo as a whole.

My initial reason for making this is because I **do not** trust 90dns and alternatives like mac2jb etawan doesn't allow for an active internet connection. By hosting it yourself, you also remove the ability for 90dns to see your search queries and the websites you access while using their DNS.

This is especially useful for the **Switch 2** and its current goldilocks firmware situation.

---

<img width="914" height="412" alt="image" src="https://github.com/user-attachments/assets/1e22426c-ad2f-42e6-a8c3-8790ea4df523" />


(quick snippy of the status section on the admin page)


## Safety measures

There are multiple safety measures in place that ensure you remain disconnected from Nintendo's servers, this firmware performs a check-in every **1000ms** (via `guard.c`) to see if it has access to Nintendo's servers. If a connection is established, it triggers a **kill-switch** and disconnects internet connectivity.

Other things that could also trigger the internet cut include:

| Check | Description |
|---|---|
| **Blocklist** | whether the blocklist tables are present and intact. |
| **Filter self-test** | if fake Nintendo packets are being dropped for the connectivity check |
| **DNS sinkhole** | Nintendo hostnames that resolve to the sinkhole. |
| **DNS interception** | DNS sent to an outside server is still caught and redirected. |
| **DHCP** | it still gives out the ESP as the only DNS server. |
| **DNS server heartbeat** | the ESP's DNS server has responded within the last 3 seconds. |
| **Routing state** | routing must not be on while internet is supposed to be cut. |

## Building & flashing

### Supported boards

Any board built on one of these chips, with **4 MB or more of flash**:

| Chip | `set-target` value | BOOT/reset button |
|---|---|---|
| ESP32 (original) | `esp32` | GPIO0 |
| ESP32-S2 | `esp32s2` | GPIO0 |
| ESP32-S3 | `esp32s3` | GPIO0 |
| ESP32-C3 | `esp32c3` | GPIO9 |
| ESP32-C6 | `esp32c6` | GPIO9 |

**Not supported:**
- **ESP32-H2 and ESP32-P4:** no Wi-Fi.
- **ESP8266:** different SDK.
- **ESP32-C2:** not enough RAM.

> Only ESP32-S3 has been tested on real hardware. The other chips build and should work, but have not been tested on real hardware.

**Not sure which chip you have?** Plug the board in and run:
```bash
pip install esptool
python -m esptool flash_id
```
It prints the chip (e.g. `Chip is ESP32-C3`) and the flash size.

### 1. Install ESP-IDF

Install [ESP-IDF **v5.3.x**](https://docs.espressif.com/projects/esp-idf/en/v5.3.3/esp32/get-started/index.html) by following Espressif's guide for your OS.

### 2. Get the code and choose your chip

```bash
git clone https://github.com/o-synapse/espressif-nxblock.git
cd espressif-nxblock
. $HOME/esp/esp-idf/export.sh        # Windows: use the "ESP-IDF CMD" shortcut instead
idf.py set-target esp32c3            # replace with your chip from the table above
```

The build defaults to **4 MB** of flash, which also works on 8 MB and 16 MB boards.

### 3. Build and flash

Find your board's serial port:
- **macOS:** `ls /dev/cu.usbmodem* /dev/cu.usbserial*`
- **Linux:** `ls /dev/ttyACM* /dev/ttyUSB*`
- **Windows:** check Device Manager → Ports (e.g. `COM3`)

Then build and flash it, replacing `PORT` with your port:
```bash
idf.py build
idf.py -p PORT flash monitor         # Ctrl+] exits the monitor
```

### 4. (Optional) Make a single `.bin` to share

```bash
idf.py merge-bin -o nxblock-merged.bin
```

- This writes `build/nxblock-merged.bin`, and only works on the chip you built it for.
- The address you flash it at depends on the chip:
  - **ESP32 and ESP32-S2:** `0x1000`
  - **S3, C3 and C6:** `0x0`

Flash it with esptool:
```bash
python -m esptool -p PORT -b 460800 write_flash --flash_size detect 0x0 build/nxblock-merged.bin
```
On ESP32 and ESP32-S2, use `0x1000` instead of `0x0`.

You can also use the [Espressif web flasher](https://espressif.github.io/esptool-js/) in Chrome or Edge.

### Troubleshooting

- **"Failed to connect" / no port:**
  - Try another USB cable (some are charge-only).
  - Or put the board into download mode: **hold BOOT, tap RESET, release BOOT**, then flash again.
- **"Wrong chip" / boot loop after flashing:** `set-target` doesn't match your chip.
  - Run `idf.py set-target <your chip>` again, then rebuild.
- **Clean install:** to wipe all saved settings (Wi-Fi, admin password, learned IPs), erase the flash first:
  ```bash
  idf.py -p PORT erase-flash
  ```

### First boot

1. The board starts a Wi-Fi hotspot called **`nxblock`**.
2. Join it and open **http://192.168.4.1** to choose the upstream Wi-Fi network.
3. Internet access turns on only after the blocking checks pass.
4. To reset the Wi-Fi settings, hotspot password and admin password, hold the **BOOT** button for 5 seconds.
