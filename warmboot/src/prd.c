// prd: physical read of a reserved (no-map) region via ioremap, hexdump to dmesg.
#include <linux/module.h>
#include <linux/kernel.h>
#include <asm/io.h>

static unsigned long pa;
static unsigned long len = 256;
module_param(pa, ulong, 0644);
module_param(len, ulong, 0644);

static int __init prd_init(void)
{
	void __iomem *m;
	unsigned long i, j;
	char line[3 * 16 + 8];
	int n;

	m = __ioremap(pa, len, __pgprot(PROT_DEVICE_nGnRE));
	if (!m) { printk("prd: ioremap(%#lx,%lu) failed\n", pa, len); return -EIO; }
	printk("prd: pa=%#lx len=%lu va=%px\n", pa, len, m);
	for (i = 0; i < len; i += 16) {
		n = 0;
		for (j = 0; j < 16 && i + j < len; j++)
			n += sprintf(line + n, "%02x ", readb(m + i + j));
		line[n] = 0;
		printk("prd: %08lx %s\n", pa + i, line);
	}
	__iounmap(m);
	return 0;
}
static void __exit prd_exit(void) { }
module_init(prd_init);
module_exit(prd_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("phys read via ioremap");
