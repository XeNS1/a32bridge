#pragma once
#include <jni.h>
namespace a32bridge::nb {
// Called on the Java main thread while loading SDL. A plain app_process
// without a main Looper can still exercise the DSO loader independently.
void bindMainLooper(JNIEnv* env);
void dispatchOnMain(JNIEnv* env,jclass owner,jmethodID method,jvalue argument,bool integer);
}
