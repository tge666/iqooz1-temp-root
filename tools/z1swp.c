/*
 * z1swp.c - read UFS Secure Write Protect Configuration Blocks on iQOO Z1 (PD1986)
 *
 * Hand-crafted kernel module for 4.14.186+ (no kernel headers / no kbuild).
 *
 * Why a raw .ko: SECURITY PROTOCOL 0xEC must go to the UFS RPMB W-LU
 * (scsi 0:0:0:49476).  The kernel has no CHR_DEV_SG / BLK_DEV_BSG, and
 * /dev/rpmb0 (MTK driver, Trustonic path) only allows 0x01..0x04 requests,
 * so SEC_CONF_READ (0x0007) is unreachable from user space.
 *
 * What it does:
 *   rdev = ufs_mtk_rpmb_get_raw_dev()
 *   rpmb_cmd_seq(rdev, cmds, 2)
 *     cmds[0] flags=RPMB_F_WRITE -> SECURITY PROTOCOL OUT  (request frame)
 *     cmds[1] flags=0            -> SECURITY PROTOCOL IN   (response frame)
 *   request: req_resp=0x0007, block_count=1, data[0]=LUN
 *
 * Build (addresses must be refreshed from /proc/kallsyms after every boot,
 * KASLR changes them; see z1swp_build.py):
 *   aarch64-linux-android24-clang -c -O2 -ffreestanding -fno-builtin \
 *     -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
 *     -fno-common -fno-pic -DA_GETRAW=... -DA_CMDSEQ=... -DA_PRINTK=... \
 *     -DA_ALLOCF=... -o z1swp.ko z1swp.c
 *   adb push z1swp.ko /data/local/tmp/ ; adb shell su -c 'insmod ...'
 *   dmesg | grep z1swp
 *
 * Kernel-side notes:
 *  - frames MUST come from rpmb_alloc_frames() (kzalloc): module .bss is
 *    vmalloc and __swiotlb_map_sg_attrs faults on it in scsi_dma_map.
 *  - MODVERSIONS: fake `__versions` section (one bogus entry) so versindex
 *    != 0 -> check_version() only warns "no symbol version for module_layout".
 *  - struct module layout for this exact kernel (offsets verified against
 *    disassembly of do_init_module / SyS_delete_module / module_enable_ro).
 *  - arm64 module_frob_arch_sections requires .plt and .init.plt to exist.
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

struct rpmb_frame {
    u8 stuff[196];
    u8 key_mac[32];
    u8 data[256];
    u8 nonce[16];
    u8 write_counter[4];
    u8 addr[2];
    u8 block_count[2];
    u8 result[2];
    u8 req_resp[2];
} __attribute__((packed));

struct rpmb_cmd {
    u32 flags;
    u32 nframes;
    struct rpmb_frame *frames;
};

typedef void *rpmb_dev_t;

#ifndef A_GETRAW
#define A_GETRAW   0x0UL
#endif
#ifndef A_CMDSEQ
#define A_CMDSEQ   0x0UL
#endif
#ifndef A_PRINTK
#define A_PRINTK   0x0UL
#endif
#ifndef A_ALLOCF
#define A_ALLOCF   0x0UL
#endif

static void dumpdata(int (*pk)(const char *, ...), struct rpmb_frame *p)
{
    int j;
    for (j = 0; j < 256; j += 16)
        pk("D%02x: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
           j, p->data[j+0], p->data[j+1], p->data[j+2], p->data[j+3],
           p->data[j+4], p->data[j+5], p->data[j+6], p->data[j+7],
           p->data[j+8], p->data[j+9], p->data[j+10], p->data[j+11],
           p->data[j+12], p->data[j+13], p->data[j+14], p->data[j+15]);
}

static int swp_init(void)
{
    rpmb_dev_t (*getraw)(void) = (void *)A_GETRAW;
    int (*cmdseq)(rpmb_dev_t, struct rpmb_cmd *, u32) = (void *)A_CMDSEQ;
    int (*pk)(const char *, ...) = (void *)A_PRINTK;
    struct rpmb_frame *(*allocf)(unsigned int) = (void *)A_ALLOCF;
    rpmb_dev_t rdev;
    struct rpmb_frame *req, *rsp, *q, *p;
    struct rpmb_cmd cmds[2];
    int lun, r;

    rdev = getraw();
    pk("z1swp: rdev=%px\n", rdev);
    if (!rdev)
        return -19;

    req = allocf(1);
    rsp = allocf(1);
    q = allocf(1);
    p = allocf(1);
    if (!req || !rsp || !q || !p)
        return -12;

    /* sanity: GET_WRITE_COUNTER (0x0002) */
    q->req_resp[1] = 0x02;
    cmds[0].flags = 1; cmds[0].nframes = 1; cmds[0].frames = q;
    cmds[1].flags = 0; cmds[1].nframes = 1; cmds[1].frames = p;
    r = cmdseq(rdev, cmds, 2);
    pk("z1swp: WC ret=%d res=%02x%02x rr=%02x%02x wc=%02x%02x%02x%02x\n",
       r, p->result[0], p->result[1], p->req_resp[0], p->req_resp[1],
       p->write_counter[0], p->write_counter[1], p->write_counter[2], p->write_counter[3]);

    /* SEC_CONF_READ (0x0007): block_count must be 1, data[0] = LUN */
    req->req_resp[1] = 0x07;
    req->block_count[1] = 0x01;
    cmds[0].frames = req; cmds[1].frames = rsp;
    for (lun = 0; lun < 8; lun++) {
        req->data[0] = (u8)lun;
        r = cmdseq(rdev, cmds, 2);
        pk("z1swp: lun=%d ret=%d res=%02x%02x rr=%02x%02x bc=%02x%02x\n", lun, r,
           rsp->result[0], rsp->result[1], rsp->req_resp[0], rsp->req_resp[1],
           rsp->block_count[0], rsp->block_count[1]);
        if (r == 0 && rsp->result[0] == 0 && rsp->result[1] == 0)
            dumpdata(pk, rsp);
    }
    return -5; /* make load fail so module is unloaded cleanly after printing */
}

/* fake struct module for 4.14.186+ (offsets verified by disassembly) */
struct fake_module {
    u8 pad0[0x18];
    char name[56];
    u8 pad1[0x160 - 0x50];
    int (*init)(void);
    u8 pad2[0x180 - 0x168];
    u8 core_layout[80];
    u8 init_layout[80];
    u8 pad3[0x310 - 0x220];
    void (*exit)(void);
    u8 pad4[0x340 - 0x318];
};

_Static_assert(sizeof(struct fake_module) == 0x340, "size");
_Static_assert(__builtin_offsetof(struct fake_module, name) == 0x18, "name");
_Static_assert(__builtin_offsetof(struct fake_module, init) == 0x160, "init");

struct fake_module __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {
    .name = "z1swp",
    .init = swp_init,
};

struct modversion_info {
    unsigned long crc;
    char name[56];
};

static const struct modversion_info fake_ver
    __attribute__((section("__versions"), used, aligned(8))) = { 0, "zz" };

static const char z1_modinfo[]
    __attribute__((section(".modinfo"), used, aligned(1))) =
    "name=z1swp\0"
    "license=GPL\0"
    "vermagic=4.14.186+ SMP preempt mod_unload modversions aarch64\0";

static const unsigned char z1_plt_stub[4]
    __attribute__((section(".plt"), used)) = {0};
static const unsigned char z1_init_plt_stub[4]
    __attribute__((section(".init.plt"), used)) = {0};
