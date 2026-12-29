package com.androidre.example;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.AbstractJni;

/**
 * Generic CALL-mode example harness for the unidbg-harness skill
 * (references/unidbg-harness.md). Nothing here is target-specific.
 *
 * It loads a bare Android .so (args[0]) in a real Android environment, runs its
 * .init_array + JNI_OnLoad, and — with verbose on — logs every RegisterNatives
 * binding (class, name(sig), RX@..[lib]offset) and every file the target opens.
 * That is exactly how you recover a dynamic RegisterNatives mapping or pinpoint a
 * decryptor's fn_ptr without hand-writing a fake JNIEnv.
 *
 * Copy this into <ws>/unidbg/, rename, adapt (add app.callJni(...) to drive a method,
 * add an IOResolver case to seed a file), then build/run per unidbg-harness.md.
 *
 * Rules this example embodies:
 *   - adhoc_script (locked): authoring/running a harness is asked every session.
 *   - unknown stays loud: no JNI methods/files/properties are pre-seeded; an unhandled
 *     JNI call falls through to AbstractJni (throws with the signature), and resolve()
 *     returns null for unseen paths (unidbg's real default, incl. a synthesized
 *     /proc/self/maps from real memory).
 *   - emu_env_seed: to feed a file, return a ByteArrayFileIO/SimpleFileIO below — that
 *     choice is the user's; never fabricate content silently (no_fabrication).
 */
public class CallHarness extends AbstractJni implements IOResolver<AndroidFileIO> {

    private final AndroidApp app;

    CallHarness(String soPath) {
        app = AndroidApp.open(soPath);   // an APK is richer (real pkg/signature/assets) when available
        app.setJni(this);
        app.setVerbose(true);            // prints each RegisterNative(...) + file open/read/close
        app.addIOResolver(this);
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String pathname, int oflags) {
        // Observe only. To seed (emu_env_seed): e.g.
        //   if ("/proc/self/status".equals(pathname))
        //       return FileResult.success(new ByteArrayFileIO(oflags, pathname, bytes));  // value from the device
        return null;
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("usage: CallHarness <path-to-lib.so>");
            System.exit(2);
        }
        CallHarness h = new CallHarness(args[0]);
        try {
            Module m = h.app.load();     // RegisterNatives are logged as JNI_OnLoad runs
            System.out.println("loaded " + m.name + " @ 0x" + Long.toHexString(m.base));
            // Drive a bound method once the binding map is known, e.g.:
            //   Object out = h.app.callJni("com/example/Native", "sign(Ljava/lang/String;)Ljava/lang/String;", "input");
        } catch (Throwable t) {
            // JNI_OnLoad may return a bad version AFTER registering — the bindings are already logged above.
            System.out.println("JNI_OnLoad gap (bindings already registered above): " + t.getMessage());
        } finally {
            h.app.close();
        }
    }
}
