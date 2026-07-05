import serial
import time

def get_fingerprint_template():

    ser = serial.Serial(
        "COM7",
        115200,
        timeout=10
    )

    time.sleep(2)

    print("Waiting for fingerprint template...")

    template_hex = ""

    while True:

        line = ser.readline().decode(
            errors="ignore"
        ).strip()

        if not line:
            continue

        print(line)

        if line == "BEGIN_TEMPLATE":

            template_hex = ""

            while True:

                line = ser.readline().decode(
                    errors="ignore"
                ).strip()

                if line == "END_TEMPLATE":
                    break

                template_hex += line

            break

    ser.close()

    print("\nFingerprint template captured!\n")

    print("Template length:", len(template_hex))

    return bytes.fromhex(template_hex)