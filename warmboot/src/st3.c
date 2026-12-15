// st3: real warm-jump loader (T2).
// Reads the staged kernel Image, DTB and initramfs from /data/local/tmp/haret,
// builds a per-page relocation list, then runs the identical MMU-off
// trampoline and branches to the new kernel at IMG_DST with x0 = DTB PA.
//
// Trampoline invariants (learned from st2 v2/v3):
//  - all data accesses with the MMU off are Device-nGnRnE, so nothing written
//    with caches on may be re-read there unless C cleaned it to PoC;
//  - the saved SCTLR lives in x20; callee regs are saved by the asm wrapper
//    on the kernel stack before the switch;
//  - the copy loop uses aligned ldp/stp (16 bytes); lengths are rounded to 16.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/device.h>
#include <linux/platform_device.h>
#include <linux/err.h>
#include <asm/barrier.h>
#include <asm/memory.h>
#include <asm/io.h>
#include <linux/io.h>
#include <asm/cacheflush.h>

#define PSTORE_MARK 0xA00F0000UL
#define IMG_DST     0x40080000UL
#define DTB_DST     0x42F00000UL
#define RD_DST      0x43080000UL
#define IMG_PATH    "/data/local/tmp/haret/Image"
#define DTB_PATH    "/data/local/tmp/haret/t2.dtb"
#define RD_PATH     "/data/local/tmp/haret/initrd.gz"
#define IMG_MAX     0x2200000UL
#define DTB_MAX     0x40000UL
#define RD_MAX      0x800000UL
#define MAXLIST     16384

extern char tramp_start[], tramp_end[];
extern char rel_count[], rel_list[], entry_pa[], dtb_pa[];
extern unsigned long st3_enter(unsigned long tramp_va, unsigned long new_ttbr0);

asm(".pushsection .text.tramp,\"ax\"\n"
    ".balign 4\n"
    ".global tramp_start\n"
    "tramp_start:\n"
    "msr daifset, #0xf\n"
    "dsb sy\n"
    "mrs x0, clidr_el1\n"
    "and x3, x0, #0x7000000\n"
    "lsr x3, x3, #23\n"
    "cbz x3, 59f\n"
    "mov x10, #0\n"
    "58:\n"
    "add x2, x10, x10, lsr #1\n"
    "lsr x1, x0, x2\n"
    "and x1, x1, #7\n"
    "cmp x1, #2\n"
    "b.lt 57f\n"
    "msr csselr_el1, x10\n"
    "isb\n"
    "mrs x1, ccsidr_el1\n"
    "and x2, x1, #7\n"
    "add x2, x2, #4\n"
    "mov x4, #0x3ff\n"
    "and x4, x4, x1, lsr #3\n"
    "clz w5, w4\n"
    "mov x7, #0x7fff\n"
    "and x7, x7, x1, lsr #13\n"
    "56:\n"
    "mov x9, x4\n"
    "55:\n"
    "lsl x6, x9, x5\n"
    "orr x11, x10, x6\n"
    "lsl x6, x7, x2\n"
    "orr x11, x11, x6\n"
    "dc cisw, x11\n"
    "subs x9, x9, #1\n"
    "b.ge 55b\n"
    "subs x7, x7, #1\n"
    "b.ge 56b\n"
    "57:\n"
    "add x10, x10, #2\n"
    "cmp x3, x10\n"
    "b.gt 58b\n"
    "59:\n"
    "mov x10, #0\n"
    "msr csselr_el1, x10\n"
    "dsb sy\n"
    "isb\n"
    "ic iallu\n"
    "dsb sy\n"
    "isb\n"
    "mrs x20, sctlr_el1\n"
    "mov x21, x20\n"
    "bic x21, x21, #1\n"
    "bic x21, x21, #4\n"
    "bic x21, x21, #0x1000\n"
    "msr sctlr_el1, x21\n"
    "isb\n"
    /* HARET: clean+invalidate all caches BEFORE copying destinations; dirty
     * lines left by Android would otherwise write back stale data over the
     * freshly copied kernel Image/Dtb/initrd (seen as per-MB cksum mismatch). */
    "dsb sy\n"
    "mrs x0, clidr_el1\n"
    "and x3, x0, #0x7000000\n"
    "lsr x3, x3, #23\n"
    "cbz x3, 9f\n"
    "mov x10, #0\n"
    "8:\n"
    "add x2, x10, x10, lsr #1\n"
    "lsr x1, x0, x2\n"
    "and x1, x1, #7\n"
    "cmp x1, #2\n"
    "b.lt 81f\n"
    "msr csselr_el1, x10\n"
    "isb\n"
    "mrs x1, ccsidr_el1\n"
    "and x2, x1, #7\n"
    "add x2, x2, #4\n"
    "mov x4, #0x3ff\n"
    "and x4, x4, x1, lsr #3\n"
    "clz w5, w4\n"
    "mov x7, #0x7fff\n"
    "and x7, x7, x1, lsr #13\n"
    "82:\n"
    "mov x9, x4\n"
    "83:\n"
    "lsl x6, x9, x5\n"
    "orr x11, x10, x6\n"
    "lsl x6, x7, x2\n"
    "orr x11, x11, x6\n"
    "dc cisw, x11\n"
    "subs x9, x9, #1\n"
    "b.ge 83b\n"
    "subs x7, x7, #1\n"
    "b.ge 82b\n"
    "81:\n"
    "add x10, x10, #2\n"
    "cmp x3, x10\n"
    "b.gt 8b\n"
    "9:\n"
    "mov x10, #0\n"
    "msr csselr_el1, x10\n"
    "dsb sy\n"
    "isb\n"
    /* ==== MMU off ==== */
    "movz x2, #0xA00F, lsl #16\n"
    "movz x3, #0x0041\n"
    "str w3, [x2]\n"                 /* marker A */
    "dsb sy\n"
    "mov x25, xzr\n"                 /* source-sum accumulator */
    "adr x9, rel_count\n"
    "ldr x10, [x9], #8\n"
    "1:\n"
    "cbz x10, 3f\n"
    "ldr x11, [x9], #8\n"
    "ldr x12, [x9], #8\n"
    "ldr x13, [x9], #8\n"
    "2:\n"
    "ldp x14, x15, [x11], #16\n"
    "stp x14, x15, [x12], #16\n"
    "add x25, x25, x14\n"
    "add x25, x25, x15\n"
    "subs x13, x13, #16\n"
    "b.ne 2b\n"
    "subs x10, x10, #1\n"
    "b.ne 1b\n"
    "3:\n"
    "movz x3, #0x0042\n"
    "str w3, [x2, #8]\n"             /* marker B: copy done */
    "str x25, [x2, #0x188]\n"       /* source sum during copy */
    "dsb sy\n"
    /* HARET: additive sums of the copied DTB (1 KB) and Image (256 B) as
     * they sit in DRAM at branch time -> slots 10/11. */
    "movz x21, #0x42F0, lsl #16\n"
    "mov x22, xzr\n"
    "mov x23, #0x80\n"
    "6:\n"
    "ldr x24, [x21], #8\n"
    "add x22, x22, x24\n"
    "subs x23, x23, #1\n"
    "b.ne 6b\n"
    "str x22, [x2, #0x50]\n"
    "movz x21, #0x4008, lsl #16\n"
    "mov x22, xzr\n"
    "mov x23, #0x20\n"
    "7:\n"
    "ldr x24, [x21], #8\n"
    "add x22, x22, x24\n"
    "subs x23, x23, #1\n"
    "b.ne 7b\n"
    "str x22, [x2, #0x58]\n"
    "dsb sy\n"
    "adr x9, entry_pa\n"
    "ldr x15, [x9]\n"
    "cbnz x15, 4f\n"
    "5:\n"
    "movz x2, #0xA00F, lsl #16\n"
    "movz x3, #0x0044\n"
    "str w3, [x2, #24]\n"
    "dsb sy\n"
    "msr sctlr_el1, x20\n"
    "isb\n"
    "ret\n"
    "4:\n"
    "movz x3, #0x0043\n"
    "str w3, [x2, #16]\n"            /* marker C: about to branch */
    "dsb sy\n"
    /* Extend the stale msm-watchdog deadline (~60 s) so the new kernel
     * can reach its own watchdog driver; also pet once. */
    "movz x7, #0x0B01, lsl #16\n"
    "movk x7, #0x7000\n"
    "movz w8, #0x0000\n"
    "movk w8, #0x000F, lsl #16\n"
    "str w8, [x7, #0x10]\n"          /* WDT0_BARK_TIME = 30 s */
    "movz w9, #0x8000\n"
    "movk w9, #0x000F, lsl #16\n"
    "str w9, [x7, #0x14]\n"          /* WDT0_BITE_TIME = 31 s */
    "dsb sy\n"
    "mov w10, #1\n"
    "str w10, [x7, #0x08]\n"         /* WDT0_EN = 1 (re-arm after SCM disable) */
    /* NOTE: do NOT write 0x0 (ACCSCSSNBARK_INT); empirically it breaks
     * subsequent petting. Pet only via WDT0_RST at 0x4. */
    "str w10, [x7, #0x04]\n"         /* WDT0_RST */
    "dsb sy\n"
    /* HARET: 22 per-MB destination checksums -> 0xA00F0200 + i*8 */
    "movz x21, #0x4008, lsl #16\n"
    "mov x26, xzr\n"
    "movz x27, #0xA00F, lsl #16\n"
    "add x27, x27, #0x200\n"
    "wl:\n"
    "mov x22, xzr\n"
    "movz x23, #0x0002, lsl #16\n"
    "wi:\n"
    "ldr x24, [x21], #8\n"
    "add x22, x22, x24\n"
    "subs x23, x23, #1\n"
    "b.ne wi\n"
    "str x22, [x27, x26, lsl #3]\n"
    "add x26, x26, #1\n"
    "cmp x26, #22\n"
    "b.ne wl\n"
    "dsb sy\n"
    /* HARET: record CNTVCT at branch time (0xA00F0210) */
    "mrs x5, cntvct_el0\n"
    "movz x2, #0xA00F, lsl #16\n"
    "str x5, [x2, #0x210]\n"
    "dsb sy\n"
    /* HARET: halt the DWC3 USB controller (GCTL.CoreSoftReset) so its
     * legacy DMA cannot write into memory the new kernel reallocates. */
    "movz x6, #0x7000, lsl #16\n"
    "movk x6, #0xC110\n"
    "ldr w7, [x6]\n"
    "orr w7, w7, #0x800\n"
    "str w7, [x6]\n"
    "dsb sy\n"
    /* HARET: full L1D/L2 clean+invalidate by set/way.  The old kernel's
     * dirty lines (e.g. its module-area pointers) otherwise get written back
     * over this kernel's fresh allocations later -> list/pointer corruption. */
    "dsb sy\n"
    "mrs x0, clidr_el1\n"
    "and x3, x0, #0x7000000\n"
    "lsr x3, x3, #23\n"
    "cbz x3, 9f\n"
    "mov x10, #0\n"
    "8:\n"
    "add x2, x10, x10, lsr #1\n"
    "lsr x1, x0, x2\n"
    "and x1, x1, #7\n"
    "cmp x1, #2\n"
    "b.lt 81f\n"
    "msr csselr_el1, x10\n"
    "isb\n"
    "mrs x1, ccsidr_el1\n"
    "and x2, x1, #7\n"
    "add x2, x2, #4\n"
    "mov x4, #0x3ff\n"
    "and x4, x4, x1, lsr #3\n"
    "clz w5, w4\n"
    "mov x7, #0x7fff\n"
    "and x7, x7, x1, lsr #13\n"
    "82:\n"
    "mov x9, x4\n"
    "83:\n"
    "lsl x6, x9, x5\n"
    "orr x11, x10, x6\n"
    "lsl x6, x7, x2\n"
    "orr x11, x11, x6\n"
    "dc cisw, x11\n"
    "subs x9, x9, #1\n"
    "b.ge 83b\n"
    "subs x7, x7, #1\n"
    "b.ge 82b\n"
    "81:\n"
    "add x10, x10, #2\n"
    "cmp x3, x10\n"
    "b.gt 8b\n"
    "9:\n"
    "mov x10, #0\n"
    "msr csselr_el1, x10\n"
    "dsb sy\n"
    "isb\n"
    "adr x9, dtb_pa\n"
    "ldr x0, [x9]\n"
    "mov x1, xzr\n"
    "mov x2, xzr\n"
    "mov x3, xzr\n"
    "br x15\n"
    ".balign 16\n"
    ".global tramp_data\n"
    "tramp_data:\n"
    ".global rel_count\n"
    "rel_count:\n"
    ".quad 0\n"
    ".global rel_list\n"
    "rel_list:\n"
    ".space 24*16384\n"
    ".global entry_pa\n"
    "entry_pa:\n"
    ".quad 0\n"
    ".global dtb_pa\n"
    "dtb_pa:\n"
    ".quad 0\n"
    ".global tramp_end\n"
    "tramp_end:\n"
    ".popsection\n");

asm(".pushsection .text.enter,\"ax\"\n"
    ".balign 4\n"
    ".global st3_enter\n"
    "st3_enter:\n"
    "sub sp, sp, #112\n"
    "stp x19, x20, [sp, #0]\n"
    "stp x21, x22, [sp, #16]\n"
    "stp x23, x24, [sp, #32]\n"
    "stp x25, x26, [sp, #48]\n"
    "stp x27, x28, [sp, #64]\n"
    "stp x29, x30, [sp, #80]\n"
    "mrs x21, ttbr0_el1\n"
    "str x21, [sp, #96]\n"
    "mov x19, x0\n"
    "mov x20, x1\n"
    "msr ttbr0_el1, x20\n"
    "isb\n"
    "tlbi vmalle1is\n"
    "dsb ish\n"
    "isb\n"
    "blr x19\n"
    "ldr x21, [sp, #96]\n"
    "msr ttbr0_el1, x21\n"
    "isb\n"
    "tlbi vmalle1is\n"
    "dsb ish\n"
    "isb\n"
    "ldp x19, x20, [sp, #0]\n"
    "ldp x21, x22, [sp, #16]\n"
    "ldp x23, x24, [sp, #32]\n"
    "ldp x25, x26, [sp, #48]\n"
    "ldp x27, x28, [sp, #64]\n"
    "ldp x29, x30, [sp, #80]\n"
    "add sp, sp, #112\n"
    "ret\n"
    ".popsection\n");

static int dry;
module_param(dry, int, 0644);

static void haret_usb_off(void)
{
	struct device *d;

	d = bus_find_device_by_name(&platform_bus_type, NULL, "7000000.ssusb");
	if (d) {
		pr_err("st3: unbind 7000000.ssusb (stop USB DMA)\n");
		device_release_driver(d);
		put_device(d);
	} else {
		pr_err("st3: 7000000.ssusb not found\n");
	}
	d = bus_find_device_by_name(&platform_bus_type, NULL, "7000000.dwc3");
	if (d) {
		device_release_driver(d);
		put_device(d);
	}
}

static void civac(void *va, unsigned long len)
{
	unsigned long p = (unsigned long)va & ~63UL;
	unsigned long e = (unsigned long)va + len;
	for (; p < e; p += 64)
		asm volatile("dc civac, %0" :: "r"(p) : "memory");
	asm volatile("dsb sy" ::: "memory");
}

static int read_file(const char *path, void **bufp, unsigned long *lenp,
		     unsigned long max)
{
	struct file *f;
	loff_t sz;
	char *buf;
	loff_t done = 0;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f)) {
		pr_err("st3: open %s: %ld\n", path, PTR_ERR(f));
		return -ENOENT;
	}
	sz = i_size_read(file_inode(f));
	if (sz <= 0 || sz > (loff_t)max) {
		pr_err("st3: %s size %lld out of range\n", path, sz);
		filp_close(f, NULL);
		return -EFBIG;
	}
	buf = vmalloc((sz + 15) & ~15UL);
	if (!buf) {
		filp_close(f, NULL);
		return -ENOMEM;
	}
	while (done < sz) {
		int n = kernel_read(f, done, buf + done, sz - done);
		if (n <= 0) {
			pr_err("st3: read %s at %lld: %d\n", path, done, n);
			break;
		}
		done += n;
	}
	filp_close(f, NULL);
	if (done != sz) {
		vfree(buf);
		return -EIO;
	}
	memset(buf + sz, 0, ((sz + 15) & ~15UL) - sz);
	*bufp = buf;
	*lenp = (sz + 15) & ~15UL;
	return 0;
}

static int seg_overlap(unsigned long a, unsigned long alen,
		       unsigned long b, unsigned long blen)
{
	return (a < b + blen) && (b < a + alen);
}

static unsigned long bounce_pa[512];
static int bounce_cnt;

static int page_in_dests(unsigned long pa, unsigned long c,
			 unsigned long b0, unsigned long b0len,
			 unsigned long b1, unsigned long b1len,
			 unsigned long b2, unsigned long b2len,
			 unsigned long blk, unsigned long blklen)
{
	return seg_overlap(pa, c, b0, b0len) || seg_overlap(pa, c, b1, b1len) ||
	       seg_overlap(pa, c, b2, b2len) || seg_overlap(pa, c, blk, blklen);
}

static int add_buf(unsigned long *lst, int *n, void *buf, unsigned long len,
		   unsigned long dst, unsigned long b0, unsigned long b0len,
		   unsigned long b1, unsigned long b1len,
		   unsigned long b2, unsigned long b2len,
		   unsigned long blk, unsigned long blklen)
{
	unsigned long done = 0;
	while (done < len) {
		unsigned long va = (unsigned long)buf + done;
		struct page *sp = vmalloc_to_page((void *)va);
		unsigned long pa = page_to_phys(sp);
		unsigned long off = va & (PAGE_SIZE - 1);
		unsigned long c = PAGE_SIZE - off;
		if (c > len - done)
			c = len - done;
		if (*n >= MAXLIST) {
			pr_err("st3: list full\n");
			return -ENOSPC;
		}
		if (page_in_dests(pa, c, b0, b0len, b1, b1len, b2, b2len, blk, blklen)) {
			struct page *np = NULL;
			int tries = 0;
			if (off) {
				pr_err("st3: overlap on unaligned page va=%#lx\n", va);
				return -EINVAL;
			}
			if (bounce_cnt >= 512) {
				pr_err("st3: bounce table full\n");
				return -ENOSPC;
			}
			while (tries++ < 4096) {
				np = alloc_page(GFP_KERNEL);
				if (!np)
					return -ENOMEM;
				if (!page_in_dests(page_to_phys(np), c,
						   b0, b0len, b1, b1len, b2, b2len,
						   blk, blklen))
					break;
				bounce_pa[bounce_cnt++] = page_to_phys(np);
				np = NULL;
			}
			if (!np) {
				pr_err("st3: no bounce page\n");
				return -ENOMEM;
			}
			memcpy(page_address(np), (void *)(va - off), PAGE_SIZE);
			civac(page_address(np), PAGE_SIZE);
			bounce_pa[bounce_cnt++] = page_to_phys(np);
			pr_err("st3: bounced source page %#lx -> %#lx\n",
			       pa, page_to_phys(np));
			pa = page_to_phys(np);
		}
		lst[(*n) * 3 + 0] = pa;
		lst[(*n) * 3 + 1] = dst + done;
		lst[(*n) * 3 + 2] = c;
		(*n)++;
		done += c;
	}
	return 0;
}

static int __init st3_init(void)
{
	void *img = NULL, *dtb = NULL, *rd = NULL;
	unsigned long img_len = 0, dtb_len = 0, rd_len = 0;
	unsigned long blk, blk_pa, stublen, flags, x_va, img_size;
	unsigned long *l1, *l2;
	unsigned long l1_pa, l2_pa;
	u64 desc;
	int idx1, idx2, ret, nent = 0;
	unsigned long *cnt, *lst, *ent, *dtbp;
	unsigned long hdr_size = 0;

	stublen = tramp_end - tramp_start;
	pr_err("st3: loader start, tramp=%lu\n", stublen);

	ret = read_file(IMG_PATH, &img, &img_len, IMG_MAX);
	if (ret) goto out;
	ret = read_file(DTB_PATH, &dtb, &dtb_len, DTB_MAX);
	if (ret) goto out;
	ret = read_file(RD_PATH, &rd, &rd_len, RD_MAX);
	if (ret) goto out;

	img_size = *(u32 *)((char *)img + 0x10);
	hdr_size = img_size;
	{
		u32 magic = *(u32 *)((char *)img + 0x38);
		u32 dmagic = *(u32 *)((char *)dtb); /* be32 d00dfeed read as LE */
		pr_err("st3: img=%lu dtb=%lu rd=%lu image_size=%#lx magic=%08x dtbmagic=%08x\n",
		       img_len, dtb_len, rd_len, img_size, magic, dmagic);
		if (magic != 0x644d5241 || img_size == 0 || img_size > IMG_MAX) {
			pr_err("st3: bad Image header\n");
			ret = -EINVAL;
			goto out;
		}
		if (dmagic != 0xedfe0dd0) {
			pr_err("st3: bad DTB magic\n");
			ret = -EINVAL;
			goto out;
		}
		if (img_size > img_len)
			img_size = img_len;
	}
	img_len = (img_size + 15) & ~15UL;

	blk = __get_free_pages(GFP_KERNEL, 9);
	if (!blk) { pr_err("st3: no 2MB block\n"); ret = -ENOMEM; goto out; }
	blk_pa = virt_to_phys((void *)blk);
	if (blk_pa & 0x1fffff) { ret = -EINVAL; goto out_freeblk; }
	x_va = blk_pa;

	memcpy((void *)blk, tramp_start, stublen);
	flush_icache_range(blk, blk + stublen);

	cnt = (unsigned long *)(blk + (rel_count - tramp_start));
	lst = (unsigned long *)(blk + (rel_list - tramp_start));
	ent = (unsigned long *)(blk + (entry_pa - tramp_start));
	dtbp = (unsigned long *)(blk + (dtb_pa - tramp_start));

	ret = add_buf(lst, &nent, img, img_len, IMG_DST,
		      IMG_DST, img_len, DTB_DST, dtb_len, RD_DST, rd_len,
		      blk_pa, 0x200000);
	pr_err("st3: after img nent=%d img_len=%#lx\n", nent, img_len);
	if (ret) goto out_freeblk;
	ret = add_buf(lst, &nent, dtb, dtb_len, DTB_DST,
		      IMG_DST, img_len, DTB_DST, dtb_len, RD_DST, rd_len,
		      blk_pa, 0x200000);
	pr_err("st3: after dtb nent=%d dtb_len=%#lx\n", nent, dtb_len);
	if (ret) goto out_freeblk;
	ret = add_buf(lst, &nent, rd, rd_len, RD_DST,
		      IMG_DST, img_len, DTB_DST, dtb_len, RD_DST, rd_len,
		      blk_pa, 0x200000);
	pr_err("st3: after rd nent=%d rd_len=%#lx\n", nent, rd_len);
	if (ret) goto out_freeblk;

	*cnt = dry ? 0 : nent;
	*ent = dry ? 0 : IMG_DST;
	*dtbp = DTB_DST;
	pr_err("st3: blk_pa=%#lx entries=%d img_dst=%#lx(%#lx) dtb_dst=%#lx rd_dst=%#lx(%#lx) dry=%d\n",
	       blk_pa, nent, IMG_DST, img_len, (unsigned long)DTB_DST,
	       (unsigned long)RD_DST, rd_len, dry);

	l1 = (unsigned long *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
	l2 = (unsigned long *)__get_free_page(GFP_KERNEL | __GFP_ZERO);
	if (!l1 || !l2) { ret = -ENOMEM; goto out_freeblk; }
	l1_pa = virt_to_phys(l1);
	l2_pa = virt_to_phys(l2);
	idx1 = (x_va >> 30) & 0x1ff;
	idx2 = (x_va >> 21) & 0x1ff;
	l1[idx1] = (l2_pa & 0x0000fffffffff000ULL) | 0x3;
	desc = (blk_pa & 0x0000ffffffe00000ULL) | 0x1 | (4ULL << 2) | (3ULL << 8) |
	       (1ULL << 10) | (1ULL << 54);
	l2[idx2] = desc;

	civac((void *)blk, (stublen + 63) & ~63UL);
	if (!dry) {
		/* Drop stale dirty lines of the running kernel over the
		 * destinations; otherwise the new kernel's early reads (FDT
		 * scan, .data) are served stale values from the cache while
		 * the trampoline's Device stores went to DRAM only.  Must
		 * happen BEFORE the copy.  The FDT/dtb destination matters
		 * most: early_init_fdt_scan_reserved_mem() in
		 * arm64_memblock_init walks the whole blob. */
		{
			int wb, wi;
			void __iomem *mp = ioremap(0x9FF00000UL, PAGE_SIZE);
			if (mp) {
				for (wb = 0; wb < 22; wb++) {
					u64 v = 0;
					for (wi = 0; wi < 0x100000 / 8; wi++)
						v += *(u64 *)((char *)img + wb * 0x100000 + wi * 8);
					writeq(v, mp + 0x280 + wb * 8);
				}
				iounmap(mp);
			}
		}
		civac((void *)__va(IMG_DST), hdr_size);
		civac((void *)__va(DTB_DST), (dtb_len + 63) & ~63UL);
		civac((void *)__va(RD_DST), (rd_len + 63) & ~63UL);
		civac(img, img_len);
		civac(dtb, dtb_len);
		civac(rd, rd_len);
	}
	dsb(ishst);
	pr_err("st3: entering trampoline (dry=%d, l1=%#lx desc=%#llx)\n", dry, l1_pa, (unsigned long long)desc);

	/* HARET: the pr_errs above (and this one) write the old kernel's
	 * printk ring buffer, whose pages lie inside IMG_DST.  Those writes
	 * leave dirty cache lines that the MMU-off Device-nGnRnE copy does
	 * not snoop/invalidate; the new kernel's cacheable reads would then
	 * hit stale log text instead of its own .data (observed: trace event
	 * class raw_init = "[2026-12.. GMT+1]st3: entering trampoline").
	 * Re-clean+invalidate the destinations AFTER the last printk,
	 * immediately before the copy. */
	civac((void *)__va(IMG_DST), img_len);
	civac((void *)__va(DTB_DST), (dtb_len + 63) & ~63UL);
	civac((void *)__va(RD_DST), (rd_len + 63) & ~63UL);
	dsb(ish);

	/* haret_usb_off() hangs with the live adb gadget; USB DMA is halted
	 * at the register level inside the trampoline instead. */
	local_irq_save(flags);
	st3_enter(x_va, l1_pa & 0x0000fffffffff000ULL);
	local_irq_restore(flags);

	/* only reached if entry_pa was 0 (should not happen) */
	pr_err("st3: returned unexpectedly\n");
	free_page((unsigned long)l1);
	free_page((unsigned long)l2);
out_freeblk:
	free_pages(blk, 9);
out:
	if (img) vfree(img);
	if (dtb) vfree(dtb);
	if (rd) vfree(rd);
	return ret;
}

static void __exit st3_exit(void) { }
module_init(st3_init);
module_exit(st3_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("warm-jump loader");
