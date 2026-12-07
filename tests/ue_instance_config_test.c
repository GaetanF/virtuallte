#include "../src/runtime/ue_instance_config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void write_config_file(const char *path)
{
    FILE *f = fopen(path, "w");
    assert(f);
    fprintf(f,
            "[device]\n"
            "manufacturer = TestMaker\n"
            "model = TestModel\n"
            "firmware = 1.2.3\n"
            "serial = abc123\n"
            "\n"
            "[sim]\n"
            "sim_present = off\n"
            "imsi = 001010000000001\n"
            "iccid = 8901000000000000001\n"
            "key = 00112233445566778899aabbccddeeff\n"
            "op = 63bfa50ee6523365ff14c1f45f88737d\n"
            "amf = 8000\n"
            "\n"
            "[network]\n"
            "mcc = 001\n"
            "mnc = 01\n"
            "apn = ims\n"
            "operator_long = VeryLongOperatorName\n"
            "operator_short = VLO\n"
            "pdu_type = ipv4v6\n"
            "slice_sst = 1\n"
            "\n"
            "[backend]\n"
            "mode = real\n"
            "\n"
            "[ran]\n"
            "gnb_address = 10.0.0.1\n"
            "gnb_port = 38412\n"
            "rls_version = 3.2.8\n"
            "\n"
            "[ims]\n"
            "enabled = yes\n"
            "realm = ims.example.test\n"
            "impi = subscriber@ims.example.test\n"
            "impu = sip:alice@ims.example.test\n"
            "\n"
            "[sms]\n"
            "enabled = true\n"
            "transport = ims\n"
            "\n"
            "[pcap]\n"
            "enabled = yes\n"
            "path = /tmp/ims-capture.pcap\n"
            "\n"
            "[logging]\n"
            "level = trace\n"
            "\n"
            "[logging.domains]\n"
            "MBIM = debug\n"
            "NAS = trace\n");
    assert(fclose(f) == 0);
}

static void test_defaults_and_finalize(void)
{
    struct ue_instance_config cfg;
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(!strcmp(cfg.device.manufacturer, "Quectel"));
    assert(!strcmp(cfg.network.dnn, "internet"));
    assert(cfg.sim.sim_present);
    assert(cfg.ims.enabled);
    assert(!cfg.ims.realm[0] && !cfg.ims.impi[0] && !cfg.ims.impu[0]);
    assert(cfg.sms.enabled);
    assert(cfg.sms.transport == UE_SMS_TRANSPORT_IMS);
    assert(!cfg.pcap.enabled);
    assert(cfg.pcap.path[0] == '\0');
    assert(!cfg.use_real_backend);
    assert(!cfg.ran.rls_version_set);   /* codec default applies */
    assert(ue_instance_config_validate(&cfg) == 0);

    cfg.device.imei[0] = '\0';
    cfg.sim.imsi[0] = '\0';
    cfg.sim.iccid[0] = '\0';
    assert(ue_instance_config_finalize(&cfg, 42, true) == 0);
    assert(!strcmp(cfg.device.imei, "867530900000042"));
    assert(!strcmp(cfg.sim.imsi, "001010000000042"));
    assert(!strcmp(cfg.sim.iccid, "8901001000000000042"));
}

static void test_load_file(void)
{
    char path[] = "/tmp/virtuallte-config-test-XXXXXX";
    struct ue_instance_config cfg;
    int fd;

    fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    write_config_file(path);

    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(ue_instance_config_load_file(&cfg, path) == 0);
    unlink(path);

    assert(!strcmp(cfg.device.manufacturer, "TestMaker"));
    assert(!strcmp(cfg.device.model, "TestModel"));
    assert(!cfg.sim.sim_present);
    assert(!strcmp(cfg.sim.opc, "63bfa50ee6523365ff14c1f45f88737d"));
    assert(!strcmp(cfg.network.mcc, "001"));
    assert(!strcmp(cfg.network.mnc, "01"));
    assert(!strcmp(cfg.network.dnn, "ims"));
    assert(!strcmp(cfg.network.operator_long, "VeryLongOperatorName"));
    assert(!strcmp(cfg.network.pdu_type, "ipv4v6"));
    assert(cfg.network.slice_sst == 1);
    assert(cfg.use_real_backend);
    assert(!strcmp(cfg.ran.gnb_address, "10.0.0.1"));
    assert(cfg.ran.gnb_port == 38412);
    assert(cfg.ran.rls_version_set);
    assert(cfg.ran.rls_version[0] == 3 && cfg.ran.rls_version[1] == 2 &&
           cfg.ran.rls_version[2] == 8);
    assert(cfg.ims.enabled);
    assert(!strcmp(cfg.ims.realm, "ims.example.test"));
    assert(!strcmp(cfg.ims.impi, "subscriber@ims.example.test"));
    assert(!strcmp(cfg.ims.impu, "sip:alice@ims.example.test"));
    assert(cfg.sms.enabled);
    assert(cfg.sms.transport == UE_SMS_TRANSPORT_IMS);
    assert(cfg.pcap.enabled);
    assert(!strcmp(cfg.pcap.path, "/tmp/ims-capture.pcap"));
    assert(!strcmp(cfg.logging.level, "trace"));
    assert(cfg.logging.domain_count == 2);
    assert(!strcmp(cfg.logging.domain_names[0], "MBIM"));
    assert(!strcmp(cfg.logging.domain_levels[0], "debug"));
    assert(!strcmp(cfg.logging.domain_names[1], "NAS"));
    assert(!strcmp(cfg.logging.domain_levels[1], "trace"));
    assert(ue_instance_config_validate(&cfg) == 0);
    snprintf(cfg.ims.impu, sizeof(cfg.ims.impu), "tel:123");
    assert(ue_instance_config_validate(&cfg) != 0);
}

static int load_snippet(struct ue_instance_config *cfg, const char *text)
{
    char path[] = "/tmp/virtuallte-voice-test-XXXXXX";
    int fd = mkstemp(path), rc;
    FILE *f;

    assert(fd >= 0);
    f = fdopen(fd, "w");
    assert(f);
    fputs(text, f);
    fclose(f);
    assert(ue_instance_config_set_defaults(cfg) == 0);
    rc = ue_instance_config_load_file(cfg, path);
    unlink(path);
    return rc;
}

static void test_voice(void)
{
    struct ue_instance_config cfg;

    /* Defaults: off, no socket, 0660. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(!cfg.voice.enabled && !cfg.voice.audio_socket[0]);
    assert(cfg.voice.audio_socket_mode == 0660);

    assert(load_snippet(&cfg, "[ims]\nenabled=true\n[voice]\nenabled=true\n"
                              "audio_socket=/run/vlte/ue1/audio.sock\n"
                              "audio_socket_mode=0666\n") == 0);
    assert(cfg.voice.enabled && !strcmp(cfg.voice.audio_socket,
                                        "/run/vlte/ue1/audio.sock"));
    assert(cfg.voice.audio_socket_mode == 0666);
    assert(ue_instance_config_validate(&cfg) == 0);
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=600\n") == 0 &&
           cfg.voice.audio_socket_mode == 0600);
    assert(ue_instance_config_validate(&cfg) == 0);

    /* Not octal, too long, empty: rejected at load. */
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=0668\n") != 0);
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=rw\n") != 0);
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=00660\n") != 0);
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=\n") != 0);
    /* Owner must keep rw; no special bits. */
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=0066\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
    assert(load_snippet(&cfg, "[voice]\naudio_socket_mode=4660\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
    /* Relative socket path, voice without IMS: invalid. */
    assert(load_snippet(&cfg, "[ims]\nenabled=true\n[voice]\naudio_socket=a.sock\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
    assert(load_snippet(&cfg, "[ims]\nenabled=false\n[voice]\nenabled=true\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
}

static void test_usb(void)
{
    struct ue_instance_config cfg;

    /* Defaults: historical Raw Gadget setup; USB/IP on the loopback only. */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    assert(cfg.usb.backend == UE_USB_BACKEND_RAW_GADGET);
    assert(!strcmp(cfg.usb.profile, "mbim-acm"));
    assert(cfg.usb.vid == 0x2c7c && cfg.usb.pid == 0x0800);
    assert(!strcmp(cfg.usb.usbip_listen, "127.0.0.1") && cfg.usb.usbip_port == 3240);
    assert(!strcmp(cfg.usb.usbip_busid, "1-1") && !cfg.usb.usbip_auto_attach);

    assert(load_snippet(&cfg, "[usb]\nbackend=usbip\nprofile=mbim\npid=0801\n"
                              "[usbip]\nlisten=0.0.0.0\nport=3241\nbusid=2-3\n"
                              "auto_attach=yes\n") == 0);
    assert(cfg.usb.backend == UE_USB_BACKEND_USBIP && cfg.usb.pid == 0x0801);
    assert(!strcmp(cfg.usb.usbip_listen, "0.0.0.0") && cfg.usb.usbip_port == 3241);
    assert(!strcmp(cfg.usb.usbip_busid, "2-3") && cfg.usb.usbip_auto_attach);
    assert(ue_instance_config_validate(&cfg) == 0);

    assert(load_snippet(&cfg, "[usbip]\nport=0\n") != 0);
    assert(load_snippet(&cfg, "[usbip]\nport=65536\n") != 0);
    assert(load_snippet(&cfg, "[usbip]\nport=32a\n") != 0);
    assert(load_snippet(&cfg, "[usbip]\nauto_attach=maybe\n") != 0);
    assert(load_snippet(&cfg, "[usbip]\nbusid=1 1\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
    assert(load_snippet(&cfg, "[usb]\nprofile=mbim-only\n") == 0);
    assert(ue_instance_config_validate(&cfg) != 0);
    assert(load_snippet(&cfg, "[usb]\nbackend=usbredir\n") != 0);
}

static void test_rls_version(void)
{
    static const char *const bad[] = {
        "", "3", "3.4", "3.4.0.1", "3.4.", ".4.0", "3..0", "256.0.0",
        "3.4.x", "3 .4.0", "+3.4.0", "-1.4.0", "0003.4.0", "3,4,0",
    };
    struct ue_instance_config cfg;
    char text[64];
    size_t i;

    assert(load_snippet(&cfg, "[ran]\nrls_version = 3.4.0\n") == 0);
    assert(cfg.ran.rls_version_set);
    assert(cfg.ran.rls_version[0] == 3 && cfg.ran.rls_version[1] == 4 &&
           cfg.ran.rls_version[2] == 0);
    assert(load_snippet(&cfg, "[ran]\nrls_version = 255.0.10\n") == 0);
    assert(cfg.ran.rls_version[0] == 255 && cfg.ran.rls_version[2] == 10);
    assert(load_snippet(&cfg, "[ran]\ngnb_port = 4997\n") == 0);
    assert(!cfg.ran.rls_version_set);
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(text, sizeof(text), "[ran]\nrls_version = %s\n", bad[i]);
        assert(load_snippet(&cfg, text) < 0);
    }
}

static void test_hplmn_msisdn(void)
{
    struct ue_instance_config cfg;
    char text[128];

    assert(load_snippet(&cfg, "[sim]\nimsi=208901234567890\nhplmn=20890\n") == 0);
    assert(!strcmp(cfg.sim.hplmn, "20890"));
    assert(load_snippet(&cfg, "[sim]\nimsi=311480123456789\nhplmn=311480\n") == 0);
    assert(!strcmp(cfg.sim.hplmn, "311480"));
    assert(load_snippet(&cfg, "[sim]\nimsi=208901234567890\nhplmn=2089\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nimsi=208901234567890\nhplmn=2089A\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nimsi=208901234567890\nhplmn=20892\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nimsi=208901234567890\nhplmn=2089012\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nimsi=\nhplmn=20890\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nhplmn=20890\n") < 0); /* default imsi 20801... */
    /* [network] never supplies the HPLMN. */
    assert(load_snippet(&cfg, "[network]\nmcc=208\nmnc=90\n") == 0);
    assert(!cfg.sim.hplmn[0]);

    assert(load_snippet(&cfg, "[sim]\nmsisdn=+33612345678\n") == 0);
    assert(!strcmp(cfg.sim.msisdn, "+33612345678"));
    assert(load_snippet(&cfg, "[sim]\nmsisdn=0612345678\n") == 0);
    assert(!strcmp(cfg.sim.msisdn, "0612345678"));
    assert(load_snippet(&cfg, "[sim]\nmsisdn=12345678901234567890\n") == 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=+\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=+33 6\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=123456789012345678901\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=+123456789012345678901\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=06x\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=++33\n") < 0);
    assert(load_snippet(&cfg, "[sim]\nmsisdn=0123456789012345678901234567\n") < 0);

    /* Backward compatibility: the shipped example (keys commented out). */
    assert(ue_instance_config_set_defaults(&cfg) == 0);
    snprintf(text, sizeof(text), "%s", "packaging/ue.conf.example");
    assert(ue_instance_config_load_file(&cfg, text) == 0);
    assert(!cfg.sim.hplmn[0] && !cfg.sim.msisdn[0]);
}

int main(void)
{
    test_defaults_and_finalize();
    test_load_file();
    test_voice();
    test_usb();
    test_rls_version();
    test_hplmn_msisdn();
    return 0;
}
