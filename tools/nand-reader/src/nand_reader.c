/*
 * MT8516 Strictly Read-Only SRAM NAND Reader (v2 - interactive loop)
 * Built from mainline Linux/U-Boot MT8516 hardware definitions:
 *   - WDT:      0x10007000
 *   - TOPCKGEN: 0x10000000
 *   - PINCTRL:  0x10005000
 *   - NFI:      0x11001000
 *   - MUSB:     0x11100000
 *
 * SAFETY: Contains NO NAND program/write or erase opcodes.
 */

#include <stdint.h>

#define WDT_BASE        0x10007000UL
#define TOPCKGEN_BASE   0x10000000UL
#define PINCTRL_BASE    0x10005000UL
#define NFI_BASE        0x11001000UL
#define MUSB_BASE       0x11100000UL

/* MUSB registers (Mentor Graphics HDRC, indexed model) */
#define MUSB_INDEX      0x0E
#define MUSB_TXMAXP     0x10
#define MUSB_TXCSR      0x12
#define MUSB_RXMAXP     0x14
#define MUSB_RXCSR      0x16
#define MUSB_RXCOUNT    0x18
#define MUSB_FIFO(ep)   (0x20 + ((ep) * 4))

#define MUSB_TXCSR_TXPKTRDY     0x0001
#define MUSB_RXCSR_RXPKTRDY     0x0001

/* NFI registers (mainline Linux drivers/mtd/nand/raw/mtk_nand.c) */
#define NFI_CNFG        0x00
#define NFI_PAGEFMT     0x04
#define NFI_CON         0x08
#define NFI_ACCCON      0x0C
#define NFI_INTR_EN     0x10
#define NFI_INTR_STA    0x14
#define NFI_CMD         0x20
#define NFI_ADDRNOB     0x30
#define NFI_COLADDR     0x34
#define NFI_ROWADDR     0x38
#define NFI_STRDATA     0x40
#define NFI_CNRNB       0x44
#define NFI_DATAR       0x54
#define NFI_PIO_DIRDY   0x58
#define NFI_STA         0x60
#define NFI_CSEL        0x90
#define NFI_MASTER_STA  0x224

#define CNFG_READ_EN    (1U << 1)
#define CNFG_BYTE_RW    (1U << 6)
#define CNFG_OP_CUST    (6U << 12)

#define PAGEFMT_8K_16K  (3U)

#define CON_FIFO_FLUSH  (1U << 0)
#define CON_NFI_RST     (1U << 1)
#define CON_BRD         (1U << 8)
#define CON_SEC_SHIFT   12

#define PIO_DI_RDY       0x01
#define STA_CMD          (1U << 0)
#define STA_ADDR         (1U << 1)
#define STA_BUSY         (1U << 8)
#define NFI_FSM_CUSTDATA (0xEU << 16)
#define NFI_FSM_MASK     (0xFU << 16)
#define MASTER_STA_MASK  0x0FFFU

/* Read-only NAND commands */
#define NAND_CMD_READ0      0x00
#define NAND_CMD_READSTART  0x30
#define NAND_CMD_STATUS     0x70
#define NAND_CMD_READID     0x90
#define NAND_CMD_RESET      0xFF

/* Host protocol commands */
#define CMD_PING         0x01
#define CMD_READ_ID      0x02
#define CMD_READ_PAGES   0x03
#define CMD_PEEK_REG     0x04
#define CMD_INIT_NFI     0x05
#define CMD_GET_LAST_ERR 0x06

/* Banner capability & CMD_READ_PAGES option bits */
#define BANNER_CAP_PAGE_STATUS 0x01U
#define READ_FLAG_PAGE_STATUS  0x01U

static inline void dsb_sy(void) {
    __asm__ volatile("dsb sy" ::: "memory");
}

static inline uint8_t readb(uintptr_t addr) {
    uint8_t v = *(volatile uint8_t *)addr;
    dsb_sy();
    return v;
}

static inline uint16_t readw(uintptr_t addr) {
    uint16_t v = *(volatile uint16_t *)addr;
    dsb_sy();
    return v;
}

static inline uint32_t readl(uintptr_t addr) {
    uint32_t v = *(volatile uint32_t *)addr;
    dsb_sy();
    return v;
}

static inline void writeb(uint8_t v, uintptr_t addr) {
    *(volatile uint8_t *)addr = v;
    dsb_sy();
}

static inline void writew(uint16_t v, uintptr_t addr) {
    *(volatile uint16_t *)addr = v;
    dsb_sy();
}

static inline void writel(uint32_t v, uintptr_t addr) {
    *(volatile uint32_t *)addr = v;
    dsb_sy();
}

static void delay_loops(uint32_t count) {
    for (volatile uint32_t i = 0; i < count; i++) {
        __asm__ volatile("nop");
    }
}

/* ==================== MUSB Bulk I/O ==================== */

static uint8_t g_ep_in = 1;
static uint8_t g_ep_out = 1;
static uint16_t g_tx_maxp = 64;
static uint16_t g_rx_maxp = 64;

static void musb_discover_eps(void) {
    g_ep_in = 0;
    g_ep_out = 0;
    for (uint8_t ep = 1; ep <= 7; ep++) {
        writeb(ep, MUSB_BASE + MUSB_INDEX);
        uint16_t txm = readw(MUSB_BASE + MUSB_TXMAXP) & 0x07FFU;
        uint16_t rxm = readw(MUSB_BASE + MUSB_RXMAXP) & 0x07FFU;
        if (txm != 0 && g_ep_in == 0) {
            g_ep_in = ep;
            g_tx_maxp = txm;
        }
        if (rxm != 0 && g_ep_out == 0) {
            g_ep_out = ep;
            g_rx_maxp = rxm;
        }
    }
    if (g_ep_in == 0) { g_ep_in = 1; g_tx_maxp = 64; }
    if (g_ep_out == 0) { g_ep_out = 1; g_rx_maxp = 64; }
}

static void usb_send_packet(const uint8_t *buf, uint32_t len) {
    writeb(g_ep_in, MUSB_BASE + MUSB_INDEX);
    while (readw(MUSB_BASE + MUSB_TXCSR) & MUSB_TXCSR_TXPKTRDY) {}
    uintptr_t fifo = MUSB_BASE + MUSB_FIFO(g_ep_in);
    for (uint32_t i = 0; i < len; i++) {
        *(volatile uint8_t *)fifo = buf[i];
    }
    dsb_sy();
    uint16_t csr = readw(MUSB_BASE + MUSB_TXCSR);
    writew(csr | MUSB_TXCSR_TXPKTRDY, MUSB_BASE + MUSB_TXCSR);
    while (readw(MUSB_BASE + MUSB_TXCSR) & MUSB_TXCSR_TXPKTRDY) {}
}

static void usb_send(const void *data, uint32_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t maxp = g_tx_maxp ? g_tx_maxp : 64;
    while (len > 0) {
        uint32_t chunk = (len > maxp) ? maxp : len;
        usb_send_packet(p, chunk);
        p += chunk;
        len -= chunk;
    }
}

static uint32_t usb_recv_exact(void *data, uint32_t want) {
    uint8_t *p = (uint8_t *)data;
    uint32_t got = 0;
    uintptr_t fifo = MUSB_BASE + MUSB_FIFO(g_ep_out);
    while (got < want) {
        writeb(g_ep_out, MUSB_BASE + MUSB_INDEX);
        while (!(readw(MUSB_BASE + MUSB_RXCSR) & MUSB_RXCSR_RXPKTRDY)) {}
        uint16_t cnt = readw(MUSB_BASE + MUSB_RXCOUNT) & 0x1FFFU;
        for (uint16_t i = 0; i < cnt; i++) {
            uint8_t b = *(volatile uint8_t *)fifo;
            if (got < want) {
                p[got++] = b;
            }
        }
        dsb_sy();
        uint16_t csr = readw(MUSB_BASE + MUSB_RXCSR);
        writew(csr & ~MUSB_RXCSR_RXPKTRDY, MUSB_BASE + MUSB_RXCSR);
    }
    return got;
}

/* ==================== MT8516 Clocks & Pinmux ==================== */

static const uint16_t k_nfi_pinmux[] = {
    0x7204, 0x7504, 0x7805, 0x7104, 0x7004, 0x7604, 0x6f04, 0x6e04, 0x7704,
    0x0e06, 0x1106, 0x1606, 0x1706, 0x7304, 0x7404, 0x0f06, 0x1006, 0x1501
};

static void set_pin_mode(uint32_t pin, uint32_t mode) {
    uint32_t reg_idx = pin / 5;
    uint32_t bit = (pin % 5) * 3;
    uintptr_t addr = PINCTRL_BASE + 0x300UL + (uintptr_t)reg_idx * 0x10UL;
    uint32_t v = readl(addr);
    v &= ~(7U << bit);
    v |= ((mode & 7U) << bit);
    writel(v, addr);
}

static void mt8516_init_nfi(uint32_t acccon, uint32_t flags) {
    if (flags & 1U) {
        uint32_t mux1 = readl(TOPCKGEN_BASE + 0x004UL);
        if ((mux1 & 0x7FU) == 0 || (flags & 4U)) {
            mux1 = (mux1 & ~0x7FU) | 8U; /* CLK_TOP_CLK26M */
            writel(mux1, TOPCKGEN_BASE + 0x004UL);
        }
        writel((1U << 6) | (1U << 7) | (1U << 19), TOPCKGEN_BASE + 0x084UL);
        writel((1U << 2), TOPCKGEN_BASE + 0x09CUL);
        writel((1U << 18), TOPCKGEN_BASE + 0x0B0UL);
        delay_loops(1000);
    }
    if (flags & 2U) {
        uint32_t n = sizeof(k_nfi_pinmux) / sizeof(k_nfi_pinmux[0]);
        for (uint32_t i = 0; i < n; i++) {
            set_pin_mode(k_nfi_pinmux[i] >> 8, k_nfi_pinmux[i] & 0xFFU);
        }
    }
    if (flags & 8U) {
        if (acccon != 0) {
            writel(acccon, NFI_BASE + NFI_ACCCON);
        }
        writew(0x00F1U, NFI_BASE + NFI_CNRNB);
        writel(PAGEFMT_8K_16K, NFI_BASE + NFI_PAGEFMT);
        (void)readl(NFI_BASE + NFI_INTR_STA);
        writel(0, NFI_BASE + NFI_INTR_EN);
    }
}

/* ==================== NFI Read-Only Operations ==================== */

static uint32_t g_nfi_err = 0;
static uint32_t g_batch_nfi_err = 0;

static void nfi_reset(void) {
    writel(CON_FIFO_FLUSH | CON_NFI_RST, NFI_BASE + NFI_CON);
    uint32_t ok = 0;
    for (uint32_t t = 0; t < 20000; t++) {
        if ((readl(NFI_BASE + NFI_MASTER_STA) & MASTER_STA_MASK) == 0) {
            ok = 1;
            break;
        }
    }
    if (!ok) g_nfi_err |= (1U << 0);
    writel(CON_FIFO_FLUSH | CON_NFI_RST, NFI_BASE + NFI_CON);
    writew(0, NFI_BASE + NFI_STRDATA);
}

static void nfi_cmd(uint8_t cmd) {
    writel(cmd, NFI_BASE + NFI_CMD);
    for (uint32_t t = 0; t < 20000; t++) {
        if ((readl(NFI_BASE + NFI_STA) & STA_CMD) == 0)
            return;
    }
    g_nfi_err |= (1U << 1);
}

static void nfi_addr_byte(uint8_t b) {
    writel(b, NFI_BASE + NFI_COLADDR);
    writel(0, NFI_BASE + NFI_ROWADDR);
    writew(1, NFI_BASE + NFI_ADDRNOB);
    for (uint32_t t = 0; t < 20000; t++) {
        if ((readl(NFI_BASE + NFI_STA) & STA_ADDR) == 0)
            return;
    }
    g_nfi_err |= (1U << 2);
}

static void nfi_wait_ready(void) {
    uint32_t ok = 0;
    for (uint32_t t = 0; t < 40000; t++) {
        if ((readl(NFI_BASE + NFI_STA) & STA_BUSY) == 0) {
            ok = 1;
            break;
        }
    }
    if (!ok) g_nfi_err |= (1U << 3);
    delay_loops(1500);
}

static void nfi_read_bytes(uint8_t *buf, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        uint32_t fsm = readl(NFI_BASE + NFI_STA) & NFI_FSM_MASK;
        if (fsm != NFI_FSM_CUSTDATA) {
            uint16_t cnfg = readw(NFI_BASE + NFI_CNFG);
            writew(cnfg | CNFG_BYTE_RW | CNFG_READ_EN, NFI_BASE + NFI_CNFG);
            writel((16U << CON_SEC_SHIFT) | CON_BRD, NFI_BASE + NFI_CON);
            writew(1, NFI_BASE + NFI_STRDATA);
        }
        uint32_t ok = 0;
        for (uint32_t t = 0; t < 20000; t++) {
            if (readb(NFI_BASE + NFI_PIO_DIRDY) & PIO_DI_RDY) {
                ok = 1;
                break;
            }
        }
        if (!ok) {
            g_nfi_err |= (1U << 4);
            for (; i < len; i++) {
                buf[i] = 0xEE;
            }
            nfi_reset();
            return;
        } else {
            buf[i] = readb(NFI_BASE + NFI_DATAR);
        }
    }
}

static void nand_read_id(uint8_t id_out[8], uint8_t *status_out) {
    g_nfi_err = 0;
    nfi_reset();
    writew(CNFG_OP_CUST, NFI_BASE + NFI_CNFG);
    writel(0, NFI_BASE + NFI_CSEL);
    nfi_cmd(NAND_CMD_RESET);
    delay_loops(20000);

    nfi_reset();
    writew(CNFG_OP_CUST, NFI_BASE + NFI_CNFG);
    writel(0, NFI_BASE + NFI_CSEL);
    nfi_cmd(NAND_CMD_READID);
    nfi_addr_byte(0x00);
    nfi_read_bytes(id_out, 8);

    nfi_reset();
    writew(CNFG_OP_CUST, NFI_BASE + NFI_CNFG);
    writel(0, NFI_BASE + NFI_CSEL);
    nfi_cmd(NAND_CMD_STATUS);
    nfi_read_bytes(status_out, 1);
}

static void nand_read_page_raw(uint32_t page, uint8_t *buf, uint32_t len, uint32_t row_cycles) {
    g_nfi_err = 0;
    nfi_reset();
    writew(CNFG_OP_CUST, NFI_BASE + NFI_CNFG);
    writel(0, NFI_BASE + NFI_CSEL);
    nfi_cmd(NAND_CMD_READ0);
    nfi_addr_byte(0x00);
    nfi_addr_byte(0x00);
    nfi_addr_byte((uint8_t)(page & 0xFFU));
    nfi_addr_byte((uint8_t)((page >> 8) & 0xFFU));
    if (row_cycles >= 3) {
        nfi_addr_byte((uint8_t)((page >> 16) & 0xFFU));
    }
    nfi_cmd(NAND_CMD_READSTART);
    nfi_wait_ready();
    nfi_read_bytes(buf, len);
}

static uint32_t crc32_calc(const uint8_t *data, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

/* ==================== Main Loop ==================== */

static uint8_t g_page_buf[2176] __attribute__((aligned(8)));

struct cmd_pkt {
    uint32_t cmd;
    uint32_t arg0;
    uint32_t arg1;
    uint32_t arg2;
} __attribute__((aligned(8)));

void reader_main(void) {
    /* Disable Watchdog */
    writel(0x22000000U, WDT_BASE + 0x00UL);

    musb_discover_eps();
    delay_loops(20000);

    /* Send 16-byte early boot banner IMMEDIATELY and enter interactive command loop */
    uint8_t early[16] __attribute__((aligned(8)));
    early[0] = 'M'; early[1] = 'T'; early[2] = '8'; early[3] = '5';
    early[4] = '1'; early[5] = '6'; early[6] = 'O'; early[7] = 'K';
    early[8] = g_ep_in;
    early[9] = g_ep_out;
    early[10] = (uint8_t)(g_tx_maxp & 0xFFU);
    early[11] = (uint8_t)(g_tx_maxp >> 8);
    early[12] = (uint8_t)(g_rx_maxp & 0xFFU);
    early[13] = (uint8_t)(g_rx_maxp >> 8);
    early[14] = (uint8_t)BANNER_CAP_PAGE_STATUS;
    early[15] = 0;
    usb_send(early, sizeof(early));

    for (;;) {
        struct cmd_pkt req;
        usb_recv_exact(&req, sizeof(req));

        if (req.cmd == CMD_PING) {
            uint32_t resp[4] __attribute__((aligned(8))) = {
                0x474E4F50U, req.arg0, (uint32_t)g_tx_maxp, (uint32_t)g_ep_in
            };
            usb_send(resp, sizeof(resp));
        } else if (req.cmd == CMD_PEEK_REG) {
            uint32_t cnt = req.arg1;
            if (cnt == 0) cnt = 1;
            if (cnt > 16) cnt = 16;
            uint32_t vals[16] __attribute__((aligned(8)));
            for (uint32_t i = 0; i < cnt; i++) {
                vals[i] = readl((uintptr_t)req.arg0 + (uintptr_t)i * 4UL);
            }
            usb_send(vals, cnt * 4U);
        } else if (req.cmd == CMD_INIT_NFI) {
            mt8516_init_nfi(req.arg0, req.arg1);
            uint32_t resp[4] __attribute__((aligned(8))) = {
                0x494E4954U,
                readl(TOPCKGEN_BASE + 0x004UL),
                readl(TOPCKGEN_BASE + 0x024UL),
                readl(TOPCKGEN_BASE + 0x03CUL)
            };
            usb_send(resp, sizeof(resp));
        } else if (req.cmd == CMD_READ_ID) {
            uint8_t resp[16] __attribute__((aligned(8)));
            for (int i = 0; i < 16; i++) resp[i] = 0;
            nand_read_id(resp, &resp[8]);
            resp[12] = (uint8_t)(g_nfi_err & 0xFFU);
            resp[13] = (uint8_t)((g_nfi_err >> 8) & 0xFFU);
            uint32_t sta = readl(NFI_BASE + NFI_STA);
            resp[14] = (uint8_t)(sta & 0xFFU);
            resp[15] = (uint8_t)((sta >> 16) & 0xFFU);
            usb_send(resp, sizeof(resp));
        } else if (req.cmd == CMD_READ_PAGES) {
            uint32_t start_page = req.arg0;
            uint32_t num_pages  = req.arg1;
            uint32_t page_bytes = req.arg2 & 0xFFFFU;
            uint32_t row_cycles = (req.arg2 >> 16) & 0xFFU;
            uint32_t read_flags = (req.arg2 >> 24) & 0xFFU;
            uint32_t want_status = (read_flags & READ_FLAG_PAGE_STATUS) ? 1U : 0U;
            if (row_cycles == 0) row_cycles = 2;
            if (page_bytes == 0 || page_bytes > 2112U) page_bytes = 2112U;

            g_batch_nfi_err = 0;
            for (uint32_t i = 0; i < num_pages; i++) {
                nand_read_page_raw(start_page + i, g_page_buf, page_bytes, row_cycles);
                uint32_t page_err = g_nfi_err;
                g_batch_nfi_err |= page_err;
                uint32_t crc = crc32_calc(g_page_buf, page_bytes);
                if (page_err != 0U) {
                    /* Poison CRC so legacy hosts also reject timed-out 0xEE data. */
                    crc ^= 0xFFFFFFFFU;
                }
                g_page_buf[page_bytes + 0] = (uint8_t)(crc & 0xFFU);
                g_page_buf[page_bytes + 1] = (uint8_t)((crc >> 8) & 0xFFU);
                g_page_buf[page_bytes + 2] = (uint8_t)((crc >> 16) & 0xFFU);
                g_page_buf[page_bytes + 3] = (uint8_t)((crc >> 24) & 0xFFU);
                if (want_status) {
                    g_page_buf[page_bytes + 4] = (uint8_t)(page_err & 0xFFU);
                    g_page_buf[page_bytes + 5] = (uint8_t)((page_err >> 8) & 0xFFU);
                    g_page_buf[page_bytes + 6] = (uint8_t)((page_err >> 16) & 0xFFU);
                    g_page_buf[page_bytes + 7] = (uint8_t)((page_err >> 24) & 0xFFU);
                    usb_send(g_page_buf, page_bytes + 8U);
                } else {
                    usb_send(g_page_buf, page_bytes + 4U);
                }
                if (page_err != 0U) {
                    /* Stop remainder of batch so host retry resyncs cleanly. */
                    break;
                }
            }
        } else if (req.cmd == CMD_GET_LAST_ERR) {
            uint32_t resp[4] __attribute__((aligned(8))) = {
                0x45525253U, /* "SRRE" */
                g_nfi_err,
                g_batch_nfi_err,
                readl(NFI_BASE + NFI_STA)
            };
            usb_send(resp, sizeof(resp));
        }
    }
}
