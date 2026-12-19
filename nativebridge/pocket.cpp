#include "pocket.h"
#include <condition_variable>
#include <cstring>
#include <thread>

namespace a32bridge::nb {
namespace {
using graphics::require;
struct Event {
    Word event=0,value=0;
    ANativeWindow* window=nullptr;
    AInputQueue* queue=nullptr;
    bool method=false;
    jstring text=nullptr;
};

// One VM-attached executor owns the guest, EGL state and NDK queue. Android
// waits for lifecycle acknowledgement before it may release native objects.
class Pocket {
    Runtime& runtime_;
    std::mutex& executor_;
    ActivityTransfer transfer_;
    ANativeActivity* activity_;
    std::mutex serial_,mutex_;
    std::condition_variable cv_;
    Event job_{};
    bool pending_=false,stopping_=false,failed_=false;
    bool resumed_=false;
    // The APK can finish setup synchronously inside a JNI constructor or
    // asynchronously on the UI thread. Deliver once at the next safe point.
    jobject listener_=nullptr;
    jlong cookie_=0;
    std::optional<bool> initialized_;
    bool notified_=false;
    Word window_=0,queue_=0,nextQueue_=0x66000000;
    ANativeWindow* surface_=nullptr;
    AInputQueue* input_=nullptr;
    std::thread thread_;

    void run(JNIEnv* env,Event job) {
        if (job.method) {
            if (job.text) runtime_.request(NB_PE_TEXT,NB_PE,env,activity_->clazz,0,0,job.text);
            else runtime_.request(NB_PE_METHOD,NB_PE,env,activity_->clazz,job.value);
            return;
        }
        auto& platform=runtime_.platform();
        if (job.event==NBA_WINDOW) {
            require(job.window && !window_,"unexpected native window");
            window_=platform.addNativeWindow(job.window);
            surface_=job.window;
        }
        if (job.event>=NBA_WINDOW && job.event<=NBA_WINDOW_LOST) {
            require(window_ && surface_==job.window,"unknown native window");
            job.value=window_;
        }
        if (job.event==NBA_INPUT) {
            require(job.queue && !queue_ && nextQueue_<0x67000000,"unexpected input queue");
            input_=job.queue;
            queue_=nextQueue_++;
            platform.native.queue(input_,queue_);
        }
        if (job.event==NBA_INPUT || job.event==NBA_INPUT_LOST) {
            require(queue_ && input_==job.queue,"unknown input queue");
            job.value=queue_;
        }
        if (job.event==NBA_SAVE) transfer_.saved.clear();
        runtime_.activity(env,transfer_,job.event,job.value);
        if (job.event==NBA_CREATE) transfer_.saved.clear();
        if (job.event==NBA_WINDOW_LOST) {
            platform.removeNativeWindow(window_);
            surface_=nullptr;
            window_=0;
        }
        if (job.event==NBA_INPUT_LOST) {
            platform.native.queue(nullptr,0);
            input_=nullptr;
            queue_=0;
        }
        if (job.event==NBA_RESUME) resumed_=true;
        if (job.event==NBA_PAUSE || job.event==NBA_STOP || job.event==NBA_DESTROY) resumed_=false;
        log("PE event=%u frames=%llu",job.event,static_cast<unsigned long long>(platform.report().swaps));
        if (job.event==NBA_PAUSE || job.event==NBA_DESTROY)
            log("PE glErrors=%llu pcmBytes=%llu",static_cast<unsigned long long>(platform.report().gl_errors),
                static_cast<unsigned long long>(platform.pcmBytes8));
    }
    void serve() noexcept {
        JNIEnv* env=nullptr;
        auto* vm=activity_->vm;
        bool failed=false;
        std::unique_lock executor(executor_,std::try_to_lock);
        try {
            require(executor.owns_lock(),"NativeActivity executor busy");
            require(vm->AttachCurrentThread(&env,nullptr)==JNI_OK,"NativeActivity VM attachment");
            runtime_.platform().onStoreListener=[this](JNIEnv* env,jobject object,jlong id) {
                std::lock_guard lock(mutex_);
                auto ref=env->NewGlobalRef(object);
                require(ref,"PE listener reference");
                if (listener_) env->DeleteGlobalRef(listener_);
                listener_=ref;
                cookie_=id;
                initialized_.reset();
                notified_=false;
            };
            std::unique_lock lock(mutex_);
            for (;;) {
                cv_.wait(lock,[&]{return stopping_ || pending_ || initialized_ || (resumed_ && window_);});
                if (stopping_) break;
                const auto notification=initialized_;
                initialized_.reset();
                const bool work=pending_ && !notification;
                const Event job=job_;
                lock.unlock();
                if (env->PushLocalFrame(128)!=JNI_OK) throw std::runtime_error("NativeActivity local frame");
                if (notification) runtime_.request(NB_STORE_INIT,NB_PE,env,listener_,cookie_,*notification);
                else if (work) run(env,job);
                else runtime_.request(NB_PUMP,NB_PE,env);
                env->PopLocalFrame(nullptr);
                if (env->ExceptionCheck()) throw std::runtime_error("NativeActivity Java exception");
                lock.lock();
                if (work) {
                    pending_=false;
                    cv_.notify_all();
                    if (!job.method && job.event==NBA_DESTROY) break;
                }
            }
        } catch (const std::exception& e) {
            failed=true;
            log("PE executor stopped: %s",e.what());
        }
        if (env) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            auto& platform=runtime_.platform();
            platform.onStoreListener={};
            {
                std::lock_guard lock(mutex_);
                if (listener_) env->DeleteGlobalRef(listener_);
                listener_=nullptr;
            }
            platform.native.queue(nullptr,0);
            platform.native.bind(nullptr,0);
            if (window_) {
                try { platform.removeNativeWindow(window_); } catch (...) { failed=true; }
            }
            vm->DetachCurrentThread();
        }
        std::lock_guard lock(mutex_);
        if (failed && !stopping_ && !getenv("A32BRIDGE_CLI_DIR")) ANativeActivity_finish(activity_);
        failed_=failed;
        stopping_=true;
        pending_=false;
        cv_.notify_all();
    }
public:
    Pocket(Runtime& runtime,std::mutex& execution,ANativeActivity* activity,void* saved,size_t size)
        :runtime_(runtime),executor_(execution),activity_(activity) {
        require(activity && activity->callbacks && activity->env && activity->vm && activity->clazz,
                "invalid NativeActivity");
        require(size<=NB_ACTIVITY_LIMIT && (!size || saved),"NativeActivity state length");
        transfer_.activity=activity;
        auto& info=transfer_.info;
        const auto path=[](auto& dest,const char* value) {
            if (!value) return;
            auto n=strnlen(value,sizeof dest);
            require(n<sizeof dest,"NativeActivity path length");
            memcpy(dest,value,n+1);
        };
        path(info.internal,activity->internalDataPath);
        path(info.external,activity->externalDataPath);
        path(info.obb,activity->obbPath);
        info.sdk=activity->sdkVersion;
        info.size=static_cast<Word>(size);
        transfer_.saved.resize(size);
        if (size) memcpy(transfer_.saved.data(),saved,size);
        thread_=std::thread([this]{serve();});
    }
    ~Pocket() {
        { std::lock_guard lock(mutex_); stopping_=true;cv_.notify_all(); }
        if (thread_.joinable()) thread_.join();
    }
    void storeResult(JNIEnv* env,jobject listener,jlong cookie,jboolean result) {
        std::lock_guard lock(mutex_);
        if (!listener_ || stopping_ || cookie!=cookie_ || notified_ || !env->IsSameObject(listener,listener_)) return;
        initialized_=result!=JNI_FALSE;
        notified_=true;
        cv_.notify_all();
    }
    bool owner(JNIEnv* env,jobject obj) const { return env->IsSameObject(activity_->clazz,obj); }
    bool stoppedAfterFailure() {
        std::lock_guard lock(mutex_);
        return stopping_ && failed_;
    }
    bool send(Event job,const ARect* rect=nullptr,void** state=nullptr,size_t* length=nullptr) {
        if (std::this_thread::get_id()==thread_.get_id()) return false;
        std::lock_guard one(serial_);
        std::unique_lock lock(mutex_);
        if (stopping_) return false;
        if (rect) transfer_.rect=*rect;
        job_=job;
        pending_=true;
        cv_.notify_all();
        cv_.wait(lock,[&]{return !pending_;});
        job_={};
        if (failed_) return false;
        if (state && length && !transfer_.saved.empty()) {
            *state=malloc(transfer_.saved.size());
            if (*state) {
                *length=transfer_.saved.size();
                memcpy(*state,transfer_.saved.data(),*length);
            }
        }
        return true;
    }
};

std::mutex activeLock;
std::shared_ptr<Pocket> active;
Pocket& pocket(ANativeActivity* a) { return *static_cast<Pocket*>(a->instance); }
template<Word Id> void notify(ANativeActivity* a) { pocket(a).send({Id}); }
template<Word Id> void surface(ANativeActivity* a,ANativeWindow* w) { pocket(a).send({Id,0,w}); }
template<Word Id> void input(ANativeActivity* a,AInputQueue* q) { pocket(a).send({Id,0,nullptr,q}); }
void destroy(ANativeActivity* a) {
    notify<NBA_DESTROY>(a);
    std::shared_ptr<Pocket> old;
    { std::lock_guard lock(activeLock); old=std::move(active);a->instance=nullptr; }
}
}
void startPocket(Runtime& runtime,std::mutex& executor,ANativeActivity* a,void* state,size_t size) {
    std::unique_lock lock(activeLock);
    require(!active,"second PE activity");
    auto session=std::make_shared<Pocket>(runtime,executor,a,state,size);
    active=session;
    lock.unlock();
    a->instance=session.get();
    auto& cb=*a->callbacks;
    cb.onStart=notify<NBA_START>;
    cb.onResume=notify<NBA_RESUME>;
    cb.onPause=notify<NBA_PAUSE>;
    cb.onStop=notify<NBA_STOP>;
    cb.onDestroy=destroy;
    cb.onLowMemory=notify<NBA_MEMORY>;
    cb.onConfigurationChanged=notify<NBA_CONFIG>;
    cb.onNativeWindowCreated=surface<NBA_WINDOW>;
    cb.onNativeWindowResized=surface<NBA_RESIZE>;
    cb.onNativeWindowRedrawNeeded=surface<NBA_REDRAW>;
    cb.onNativeWindowDestroyed=surface<NBA_WINDOW_LOST>;
    cb.onInputQueueCreated=input<NBA_INPUT>;
    cb.onInputQueueDestroyed=input<NBA_INPUT_LOST>;
    cb.onWindowFocusChanged=[](ANativeActivity* a,int focus){pocket(a).send({NBA_FOCUS,Word(focus!=0)});};
    cb.onContentRectChanged=[](ANativeActivity* a,const ARect* r){if (r) pocket(a).send({NBA_RECT},r);};
    cb.onSaveInstanceState=[](ANativeActivity* a,size_t* n)->void* {
        void* result=nullptr;
        *n=0;
        pocket(a).send({NBA_SAVE},nullptr,&result,n);
        return result;
    };
    require(session->send({NBA_CREATE}),"PE NativeActivity creation failed");
}
void pocketStoreInitialized(JNIEnv* env,jobject listener,jlong cookie,jboolean result) {
    std::shared_ptr<Pocket> session;
    { std::lock_guard lock(activeLock);session=active; }
    if (session) session->storeResult(env,listener,cookie,result);
}
void sendPocketText(JNIEnv* env,jobject owner,jstring text) {
    std::shared_ptr<Pocket> session;
    { std::lock_guard lock(activeLock);session=active; }
    require(session && session->owner(env,owner) && text,"PE textbox arguments");
    // The UI thread waits for the executor. Keep the original Java String
    // alive across threads without converting or logging its contents.
    const auto release=[env](jstring ref){env->DeleteGlobalRef(ref);};
    std::unique_ptr<_jstring,decltype(release)> ref(
        static_cast<jstring>(env->NewGlobalRef(text)),release);
    require(ref && session->send({0,0,nullptr,nullptr,true,ref.get()}),"PE textbox callback failed");
}
void callPocket(JNIEnv* env,jobject owner,Word method) {
    std::shared_ptr<Pocket> session;
    { std::lock_guard lock(activeLock);session=active; }
    require(session && session->owner(env,owner),"PE activity owner");
    if (!session->send({0,method,nullptr,nullptr,true})) {
        // ANativeActivity_finish after a recorded executor failure still
        // causes Android to invoke onPause, onStop and onDestroy. There is
        // no guest left to call. Preserve the first error, avoid a second
        // AndroidRuntime exception during framework teardown.
        if ((method==PE_SUSPEND || method==PE_STOP || method==PE_UNREGISTER) &&
            session->stoppedAfterFailure()) return;
        throw std::runtime_error("PE activity method failed");
    }
}
}
