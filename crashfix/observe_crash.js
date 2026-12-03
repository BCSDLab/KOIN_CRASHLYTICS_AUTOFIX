'use strict';

const MAX_STACK_FRAMES = 1000;

// Only the dedicated emulator's Crashlytics upload setting is forced off.
// Throwable arguments, recordException calls and application failures stay real.
Java.perform(function () {
    try {
        const Crashlytics = Java.use('com.google.firebase.crashlytics.FirebaseCrashlytics');
        const ActivityThread = Java.use('android.app.ActivityThread');
        const BooleanClass = Java.use('java.lang.Boolean');
        for (const setter of Crashlytics.setCrashlyticsCollectionEnabled.overloads) {
            const argument = setter.argumentTypes[0].className;
            if (argument === 'boolean' || argument === 'java.lang.Boolean') {
                setter.implementation = function (_) {
                    return setter.call(this, argument === 'boolean' ? false : BooleanClass.$new(false));
                };
            }
        }
        const target = Crashlytics.recordException.overload('java.lang.Throwable');
        const packageName = String(ActivityThread.currentPackageName());
        const processName = String(ActivityThread.currentProcessName());
        const identity = {
            schema: 1,
            package: packageName,
            process: processName,
            pid: Process.id,
            hook: 'FirebaseCrashlytics.recordException(Throwable)'
        };
        target.implementation = function (error) {
            try {
                if (this.isCrashlyticsCollectionEnabled()) {
                    console.log('CRASHFIX_OBSERVER_ERROR');
                    this.setCrashlyticsCollectionEnabled(false);
                }
                const exceptions = [];
                let current = error;
                let complete = true;
                // IdentityHashMap detects cycles without calling application
                // equals/hashCode overrides or modifying Throwable state.
                const seen = Java.use('java.util.IdentityHashMap').$new();
                while (current !== null) {
                    if (exceptions.length >= 8 || seen.containsKey(current)) {
                        complete = false;
                        break;
                    }
                    seen.put(current, current);
                    const messageValue = current.getMessage();
                    const message = messageValue === null ? '' : String(messageValue);
                    const stack = current.getStackTrace();
                    if (message.length > 8192 || stack.length > MAX_STACK_FRAMES) {
                        complete = false;
                    }
                    const frames = [];
                    for (let i = 0; i < Math.min(stack.length, MAX_STACK_FRAMES); i++) {
                        const element = stack[i];
                        const file = element.getFileName();
                        const line = element.getLineNumber();
                        frames.push({
                            symbol: String(element.getClassName()) + '.' + String(element.getMethodName()),
                            file: file === null ? null : String(file),
                            line: line > 0 ? line : null
                        });
                    }
                    exceptions.push({
                        type: String(current.getClass().getName()),
                        message: message.substring(0, 8192),
                        frames: frames
                    });
                    current = current.getCause();
                }
                console.log('CRASHFIX_EXCEPTION ' + JSON.stringify({
                    schema: 1,
                    package: packageName,
                    process: processName,
                    pid: Process.id,
                    complete: complete,
                    exceptions: exceptions
                }));
            } catch (_) {
                console.log('CRASHFIX_OBSERVER_ERROR');
            }
            // Always call the actual method exactly once, outside the observer
            // catch. Original failures and return values propagate unchanged.
            return target.call(this, error);
        };
        console.log('CRASHFIX_READY ' + JSON.stringify(identity));
    } catch (_) {
        console.log('CRASHFIX_OBSERVER_ERROR');
    }
});
