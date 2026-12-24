/* A JVM agent that writes down, for every instruction the compiler described,
 * the method it came from and those it is inlined into, with source lines:
 *
 *   7f12ab340c60<TAB>Cart.total@Cart.java:12 Shop.pay@Shop.java:40
 *
 * between lines "+ START SIZE" and "- START" for code that comes and goes.
 * java-list.py turns that into the list of what is there now.
 *
 * The JVM reports this itself, through its public interface, so it is a fair
 * judge of what culprit reads from memory.
 *
 *   cc -shared -fPIC -I$JAVA_HOME/include -I$JAVA_HOME/include/linux \
 *      -o java-list.so java-list.c
 *   java -agentpath:./java-list.so=OUTPUT ...
 */
#include <jvmti.h>
#include <jvmticmlr.h>
#include <stdio.h>
#include <string.h>

static FILE *out;

static void write_method(jvmtiEnv *vm, jmethodID method, jint bci)
{
	char *name = NULL, *class = NULL, *file = NULL;
	jvmtiLineNumberEntry *lines = NULL;
	jint count = 0, line = -1, best = -1;
	jclass holder;

	if ((*vm)->GetMethodName(vm, method, &name, NULL, NULL) ||
	    (*vm)->GetMethodDeclaringClass(vm, method, &holder) ||
	    (*vm)->GetClassSignature(vm, holder, &class, NULL)) {
		fputs("?", out);
		return;
	}
	/* "Lcom/shop/Cart;" */
	for (char *c = class; *c; c++)
		if (*c == '/' || *c == ';')
			*c = *c == '/' ? '.' : 0;
	fprintf(out, "%s.%s", class + 1, name);
	(*vm)->GetSourceFileName(vm, holder, &file);
	(*vm)->GetLineNumberTable(vm, method, &count, &lines);
	if (bci < 0)
		bci = 0;
	for (jint i = 0; i < count; i++)
		if (lines[i].start_location <= bci && lines[i].start_location >= best) {
			best = lines[i].start_location;
			line = lines[i].line_number;
		}
	if (file && line >= 0)
		fprintf(out, "@%s:%d", file, line);
	(*vm)->Deallocate(vm, (unsigned char *)name);
	(*vm)->Deallocate(vm, (unsigned char *)class);
	(*vm)->Deallocate(vm, (unsigned char *)file);
	(*vm)->Deallocate(vm, (unsigned char *)lines);
}

static void JNICALL loaded(jvmtiEnv *vm, jmethodID method, jint size, const void *address,
			   jint maps, const jvmtiAddrLocationMap *map, const void *info)
{
	flockfile(out);
	fprintf(out, "+ %lx %d\n", (unsigned long)address, size);
	for (const jvmtiCompiledMethodLoadRecordHeader *h = info; h; h = h->next) {
		if (h->kind != JVMTI_CMLR_INLINE_INFO)
			continue;
		const jvmtiCompiledMethodLoadInlineRecord *r = (const void *)h;
		for (int i = 0; i < r->numpcs; i++) {
			const PCStackInfo *p = &r->pcinfo[i];
			fprintf(out, "%lx\t", (unsigned long)p->pc);
			for (int d = 0; d < p->numstackframes; d++) {
				if (d)
					fputc(' ', out);
				write_method(vm, p->methods[d], p->bcis[d]);
			}
			fputc('\n', out);
		}
	}
	fflush(out);
	funlockfile(out);
}

static void JNICALL unloaded(jvmtiEnv *vm, jmethodID method, const void *address)
{
	fprintf(out, "- %lx\n", (unsigned long)address);
	fflush(out);
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *java, char *path, void *reserved)
{
	jvmtiEnv *vm;
	jvmtiCapabilities want = {0};
	jvmtiEventCallbacks on = {0};

	out = fopen(path, "w");
	if (!out || (*java)->GetEnv(java, (void **)&vm, JVMTI_VERSION_1_2))
		return 1;
	want.can_generate_compiled_method_load_events = 1;
	want.can_get_line_numbers = 1;
	want.can_get_source_file_name = 1;
	on.CompiledMethodLoad = loaded;
	on.CompiledMethodUnload = unloaded;
	return (*vm)->AddCapabilities(vm, &want) ||
	       (*vm)->SetEventCallbacks(vm, &on, sizeof(on)) ||
	       (*vm)->SetEventNotificationMode(vm, JVMTI_ENABLE, JVMTI_EVENT_COMPILED_METHOD_LOAD, NULL) ||
	       (*vm)->SetEventNotificationMode(vm, JVMTI_ENABLE, JVMTI_EVENT_COMPILED_METHOD_UNLOAD, NULL);
}
