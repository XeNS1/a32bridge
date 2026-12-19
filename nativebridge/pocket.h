#pragma once
#include "runtime.h"
#include <mutex>

namespace a32bridge::nb {
void startPocket(Runtime& runtime,std::mutex& executor,ANativeActivity* activity,void* saved,size_t size);
void pocketStoreInitialized(JNIEnv*,jobject,jlong,jboolean);
void callPocket(JNIEnv* env,jobject owner,Word method);
void sendPocketText(JNIEnv* env,jobject owner,jstring text);
}
