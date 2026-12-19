#include "ui.h"
#include <android/looper.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <sys/eventfd.h>
#include <unistd.h>

namespace a32bridge::nb {
namespace {
struct Ui {
    std::mutex lock;
    std::condition_variable ready;
    JavaVM* vm=nullptr;
    ALooper* looper=nullptr;
    int fd=-1;
    struct Request {
        jclass owner;
        jmethodID method;
        jvalue argument;
        bool integer;
        uint64_t id;
        jthrowable failure=nullptr;
        bool transferError=false;
        bool complete=false;
    };
    Request* waiting=nullptr;
    uint64_t sequence=0;
    ~Ui() {
        if (looper) {
            ALooper_removeFd(looper,fd);
            ALooper_release(looper);
        }
        if (fd>=0) close(fd);
    }
    static int handle(int fd,int events,void* data) noexcept {
        auto& ui=*static_cast<Ui*>(data);
        if (!(events&ALOOPER_EVENT_INPUT)) return 0;
        std::uint64_t count;
        if (read(fd,&count,sizeof count)!=sizeof count) return 1;
        std::unique_lock guard(ui.lock);
        auto* job=ui.waiting;
        if (!job) return 1;
        JNIEnv* env=nullptr;
        if (ui.vm->GetEnv(reinterpret_cast<void**>(&env),JNI_VERSION_1_6)!=JNI_OK) return 1;
        // Snapshot on the UI thread before releasing the lock. The guest
        // may time out and discard its stack request during the Java call.
        const auto id=job->id;
        const auto method=job->method;
        const auto owner=static_cast<jclass>(env->NewLocalRef(job->owner));
        const bool integer=job->integer;
        auto arg=job->argument;
        if (!integer && arg.l) arg.l=owner?env->NewLocalRef(arg.l):nullptr;
        guard.unlock();
        if (owner && !env->ExceptionCheck()) env->CallStaticVoidMethodA(owner,method,&arg);
        const auto failure=env->ExceptionOccurred();
        if (failure) env->ExceptionClear();
        if (owner) env->DeleteLocalRef(owner);
        if (!integer && arg.l) env->DeleteLocalRef(arg.l);

        guard.lock();
        // A new request may already occupy the same stack address.
        if (ui.waiting && ui.waiting->id==id) {
            if (failure) {
                ui.waiting->failure=static_cast<jthrowable>(env->NewGlobalRef(failure));
                if (!ui.waiting->failure) {
                    ui.waiting->transferError=true;
                    env->ExceptionClear();
                }
            }
            ui.waiting->complete=true;
            ui.ready.notify_one();
        }
        if (failure) env->DeleteLocalRef(failure);
        return 1;
    }
};
Ui& uiThread() {
    static Ui ui;
    return ui;
}
}
void bindMainLooper(JNIEnv* env) {
    auto* looper=ALooper_forThread();
    if (!looper) return;
    auto cls=env->FindClass("android/os/Looper");
    if (!cls) return;
    auto main=env->GetStaticMethodID(cls,"getMainLooper","()Landroid/os/Looper;");
    if (!main) return;
    auto current=env->GetStaticMethodID(cls,"myLooper","()Landroid/os/Looper;");
    if (!current) return;
    auto first=env->CallStaticObjectMethod(cls,main);
    if (env->ExceptionCheck()) return;
    auto here=env->CallStaticObjectMethod(cls,current);
    if (env->ExceptionCheck() || !first || !env->IsSameObject(first,here)) return;
    auto& ui=uiThread();
    std::lock_guard guard(ui.lock);
    if (ui.looper) return;
    if (env->GetJavaVM(&ui.vm)!=JNI_OK) throw std::runtime_error("No Java VM for main Looper");
    const int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if (fd<0) throw std::runtime_error("Could not allocate UI event");
    if (ALooper_addFd(looper,fd,ALOOPER_POLL_CALLBACK,ALOOPER_EVENT_INPUT,Ui::handle,&ui)!=1) {
        close(fd);
        throw std::runtime_error("Could not register UI event");
    }
    ALooper_acquire(looper);
    ui.looper=looper;
    ui.fd=fd;
}
void dispatchOnMain(JNIEnv* env,jclass owner,jmethodID method,jvalue argument,bool integer) {
    auto& ui=uiThread();
    std::unique_lock guard(ui.lock);
    if (!ui.looper) throw std::runtime_error("SDL did not bind the Android main Looper");
    if (ui.looper==ALooper_forThread()) {
        guard.unlock();
        env->CallStaticVoidMethodA(owner,method,&argument);
        return;
    }
    if (ui.waiting) throw std::runtime_error("Overlapping UI call");
    // Method.owner is a global ref. Only the array argument needs promotion.
    Ui::Request request{owner,method,argument,integer,++ui.sequence};
    if (!integer && argument.l) {
        request.argument.l=env->NewGlobalRef(argument.l);
        if (!request.argument.l) return;
    }
    ui.waiting=&request;
    const std::uint64_t one=1;
    const bool signalled=write(ui.fd,&one,sizeof one)==sizeof one;
    const bool done=signalled && ui.ready.wait_for(guard,std::chrono::seconds{5},[&]{return request.complete;});
    ui.waiting=nullptr;
    if (!integer && request.argument.l) env->DeleteGlobalRef(request.argument.l);
    if (!done) throw std::runtime_error("Main Looper request timed out");
    if (request.transferError) throw std::runtime_error("Cannot retain UI exception");
    if (request.failure) {
        env->Throw(request.failure);
        env->DeleteGlobalRef(request.failure);
    }
}
}
