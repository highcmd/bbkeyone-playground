// prw: zero a physical (no-map) page via ioremap
#include <linux/module.h>
#include <linux/kernel.h>
#include <asm/io.h>
static unsigned long pa = 0x9FF00000UL;
static unsigned long len = 64;
module_param(pa, ulong, 0644);
module_param(len, ulong, 0644);
static int __init prw_init(void)
{
	void __iomem *m = __ioremap(pa, len, __pgprot(PROT_DEVICE_nGnRE));
	unsigned long i;
	if (!m) { printk("prw: ioremap failed\n"); return -EIO; }
	for (i = 0; i < len; i++) writeb(0, m + i);
	__iounmap(m);
	printk("prw: zeroed %#lx len %lu\n", pa, len);
	return 0;
}
static void __exit prw_exit(void) { }
module_init(prw_init); module_exit(prw_exit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("phys zero");
