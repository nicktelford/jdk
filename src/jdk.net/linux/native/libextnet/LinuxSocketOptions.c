/*
 * Copyright (c) 2017, 2020, Oracle and/or its affiliates. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 * This code is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 only, as
 * published by the Free Software Foundation.  Oracle designates this
 * particular file as subject to the "Classpath" exception as provided
 * by Oracle in the LICENSE file that accompanied this code.
 *
 * This code is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * version 2 for more details (a copy is included in the LICENSE file that
 * accompanied this code).
 *
 * You should have received a copy of the GNU General Public License version
 * 2 along with this work; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * Please contact Oracle, 500 Oracle Parkway, Redwood Shores, CA 94065 USA
 * or visit www.oracle.com if you need additional information or have any
 * questions.
 */
#include <sys/socket.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

#include <jni.h>
#include <netinet/tcp.h>
#include <netinet/in.h>
#include "jni_util.h"
#include "jdk_net_LinuxSocketOptions.h"

#ifndef SO_INCOMING_NAPI_ID
#define SO_INCOMING_NAPI_ID    56
#endif

#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,13,0)
#include <linux/tls.h>
#endif

static void handleError(JNIEnv *env, jint rv, const char *errmsg) {
    if (rv < 0) {
        if (errno == ENOPROTOOPT) {
            JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
                    "unsupported socket option");
        } else {
            JNU_ThrowByNameWithLastError(env, "java/net/SocketException", errmsg);
        }
    }
}

static jint socketOptionSupported(jint level, jint optname) {
    jint one = 1;
    jint rv, s;
    socklen_t sz = sizeof (one);
    s = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) {
        return 0;
    }
    rv = getsockopt(s, level, optname, (void *) &one, &sz);
    if (rv != 0 && errno == ENOPROTOOPT) {
        rv = 0;
    } else {
        rv = 1;
    }
    close(s);
    return rv;
}

static void copyBytes
(JNIEnv *env, jobject obj, const char *fieldName, void *dest, int length) {
    jbyteArray array = (jbyteArray) JNU_GetFieldByName(env, NULL, obj, fieldName, "[B").l;
    if ((*env)->GetArrayLength(env, array) != length) {
        JNU_ThrowIllegalArgumentException(env, "invalid data size in TLSCryptoInfo");
        return;
    }
    jbyte *bytes = (*env)->GetByteArrayElements(env, array, NULL);
    memcpy(dest, bytes, length);
    (*env)->ReleaseByteArrayElements(env, array, bytes, 0);
}

static jint mkCryptoInfo(JNIEnv *env, jobject jsslsession, void *crypto, int *sz) {
    jboolean hasException;

    // todo: ensure the type of our SSLSession is sun.security.ssl.SSLSession
    switch (JNU_IsInstanceOfByName(env, jsslsession, "sun/security/ssl/SSLSession")) {
        case 0:
            JNU_ThrowIllegalArgumentException(env, "must be a sun.security.ssl.SSLSession object");
            __attribute__ ((fallthrough));
        case -1:
            return 1;
        default:
            break;
    }

    // todo: get the TLS version enums we want to compare with from sun.security.ssl.ProtocolVersion (TLS12, TLS13)
    // todo: check TLS version is as expected

    // todo: get readCipher, ensure it's an instance of
    // sun.security.ssl.SSLCipher.T13GcmReadCipherGenerator.GcmReadCipher, or
    // sun.security.ssl.SSLCipher.T12GcmReadCipherGenerator.GcmReadCipher
    // todo: get readCipher.sslCipher, ensure it's one of:
    //   sun.security.ssl.SSLCipher#B_AES_128_GCM, sun.security.ssl.SSLCipher#B_AES_256_GCM,
    //   sun.security.ssl.SSLCipher#B_AES_128_GCM_IV, or sun.security.ssl.SSLCipher#B_AES_256_GCM_IV
    // todo: generate crypto structure

    // todo: get writeCipher, ensure it's an instance of
    // sun.security.ssl.SSLCipher.T13GcmWriteCipherGenerator.GcmWriteCipher, or
    // sun.security.ssl.SSLCipher.T12GcmWriteCipherGenerator.GcmWriteCipher
    // todo: get readCipher.sslCipher, ensure it's one of:
    //   sun.security.ssl.SSLCipher#B_AES_128_GCM, sun.security.ssl.SSLCipher#B_AES_256_GCM,
    //   sun.security.ssl.SSLCipher#B_AES_128_GCM_IV, or sun.security.ssl.SSLCipher#B_AES_256_GCM_IV
    // todo: generate crypto structure

}

static jint mkCryptoInfo(JNIEnv *env, jobject jcrypto, void *crypto, int *sz) {
    jboolean hasException;

    switch (JNU_IsInstanceOfByName(env, jcrypto, "javax/net/ssl/TLSCryptoInfo")) {
        case 0:
            JNU_ThrowIllegalArgumentException(env,
                "must be a TLSCryptoInfo object");
            __attribute__ ((fallthrough));
        case -1:
            return 1;
        default:
            break;
    }

    jobject TLS_1_2 = JNU_GetStaticFieldByName(env, &hasException,
        "javax/net/ssl/TLSCryptoInfo$Version", "TLS_1_2",
        "Ljavax/net/ssl/TLSCryptoInfo$Version;").l;
    if (hasException == JNI_TRUE) return 1;

    jobject TLS_1_3 = JNU_GetStaticFieldByName(env, &hasException,
        "javax/net/ssl/TLSCryptoInfo$Version", "TLS_1_3",
        "Ljavax/net/ssl/TLSCryptoInfo$Version;").l;
    if (hasException == JNI_TRUE) return 1;

    jobject Version = JNU_GetFieldByName(env, &hasException, jcrypto, "version",
        "Ljavax/net/ssl/TLSCryptoInfo$Version;").l;
    if (hasException == JNI_TRUE) return 1;

    jchar version;
    if ((*env)->IsSameObject(env, Version, TLS_1_2)) {
        version = TLS_1_2_VERSION;
    } else if ((*env)->IsSameObject(env, Version, TLS_1_3)) {
        version = TLS_1_3_VERSION;
    } else {
        JNU_ThrowIllegalArgumentException(env,
            "invalid TLS version; only TLS 1.2 and 1.3 are supported");
        return 1;
    }

    const char* AES_GCM_128 = "javax/net/ssl/TLSCryptoInfo$AES_GCM_128";
    if (JNU_IsInstanceOfByName(env, jcrypto, AES_GCM_128)) {
        // AES_GCM_128
        struct tls12_crypto_info_aes_gcm_128 out;
        out.info.version = version;
        out.info.cipher_type = TLS_CIPHER_AES_GCM_128;

        copyBytes(env, jcrypto, "iv", out.iv,
            TLS_CIPHER_AES_GCM_128_IV_SIZE);
        copyBytes(env, jcrypto, "sequenceNumber", out.rec_seq,
            TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE);
        copyBytes(env, jcrypto, "key", out.key,
            TLS_CIPHER_AES_GCM_128_KEY_SIZE);
        copyBytes(env, jcrypto, "salt", out.salt,
            TLS_CIPHER_AES_GCM_128_SALT_SIZE);
        crypto = (void*) &out;
        *sz = sizeof(out);
    } else {
        // AES_GCM_256
        struct tls12_crypto_info_aes_gcm_256 out;
        out.info.version = version;
        out.info.cipher_type = TLS_CIPHER_AES_GCM_256;

        copyBytes(env, jcrypto, "iv", out.iv,
            TLS_CIPHER_AES_GCM_256_IV_SIZE);
        copyBytes(env, jcrypto, "sequenceNumber", out.rec_seq,
            TLS_CIPHER_AES_GCM_256_REC_SEQ_SIZE);
        copyBytes(env, jcrypto, "key", out.key,
            TLS_CIPHER_AES_GCM_256_KEY_SIZE);
        copyBytes(env, jcrypto, "salt", out.salt,
            TLS_CIPHER_AES_GCM_256_SALT_SIZE);
        crypto = (void*) &out;
        *sz = sizeof(out);
    }
    return 0;
}

/*
 * Declare library specific JNI_Onload entry if static build
 */
DEF_STATIC_JNI_OnLoad

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTcpUlp
 * Signature: (ILjava/lang/String;)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTcpUlp0
(JNIEnv *env, jobject unused, jint fd, jstring optval) {
#ifdef TCP_ULP
    const char *ulp;
    int sz;
    int rv;
    ulp = (*env)->GetStringUTFChars(env, optval, NULL) ;
    sz = (*env)->GetStringUTFLength(env, optval);
    rv = setsockopt(fd, SOL_TCP, TCP_ULP, ulp, sz);
    (*env)->ReleaseStringUTFChars(env, optval, ulp);
    handleError(env, rv, "set option TCP_ULP failed");
#else
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    tcpUlpSupported
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_tcpUlpSupported0
(JNIEnv *env, jobject unused) {
#ifdef TCP_ULP
    return socketOptionSupported(SOL_TCP, TCP_ULP);
#else
    return false;
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTlsTx
 * Signature: (ILjavax/net/ssl/TLSCryptoInfo;)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTlsTx0
(JNIEnv *env, jobject unused, jint fd, jobject optval) {
#ifdef TLS_TX
    int rv;
    int sz;
    void* crypto_info = NULL;
    rv = mkCryptoInfo(env, optval, crypto_info, &sz);
    if (rv == 0) {
        rv = setsockopt(fd, SOL_TLS, TLS_TX, crypto_info, sz);
    }
    handleError(env, rv, "set option TLS_TX failed");
#else
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getTlsTx
 * Signature: (I)Ljavax/net/ssl/TLSCryptoInfo;
 */
JNIEXPORT jobject JNICALL Java_jdk_net_LinuxSocketOptions_getTlsTx0
(JNIEnv *env, jobject unused, jint fd) {
#ifdef TLS_TX
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#else
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#endif
    return NULL;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    tlsTxSupported
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_tlsTxSupported0
(JNIEnv *env, jobject unused) {
#ifdef TLS_TX
    return socketOptionSupported(SOL_TLS, TLS_TX);
#else
    return false;
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTlsRx
 * Signature: (ILjavax/net/ssl/TLSCryptoInfo;)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTlsRx0
(JNIEnv *env, jobject unused, jint fd, jobject optval) {
#ifdef TLS_RX
    int rv;
    int sz;
    void* crypto_info = NULL;
    rv = mkCryptoInfo(env, optval, crypto_info, &sz);
    if (rv == 0) {
        rv = setsockopt(fd, SOL_TLS, TLS_RX, crypto_info, sz);
    }
    handleError(env, rv, "set option TLS_RX failed");
#else
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getTlsRx
 * Signature: (I)Ljavax/net/ssl/TLSCryptoInfo;
 */
JNIEXPORT jobject JNICALL Java_jdk_net_LinuxSocketOptions_getTlsRx0
(JNIEnv *env, jobject unused, jint fd) {
#ifdef TLS_RX
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#else
    JNU_ThrowByName(env, "java/lang/UnsupportedOperationException",
            "unsupported socket option");
#endif
    return NULL;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    tlsRxSupported
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_tlsRxSupported0
(JNIEnv *env, jobject unused) {
#ifdef TLS_RX
    return socketOptionSupported(SOL_TLS, TLS_RX);
#else
    return false;
#endif
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setQuickAck
 * Signature: (II)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setQuickAck0
(JNIEnv *env, jobject unused, jint fd, jboolean on) {
    int optval;
    int rv;
    optval = (on ? 1 : 0);
    rv = setsockopt(fd, SOL_SOCKET, TCP_QUICKACK, &optval, sizeof (optval));
    handleError(env, rv, "set option TCP_QUICKACK failed");
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getQuickAck
 * Signature: (I)Z;
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_getQuickAck0
(JNIEnv *env, jobject unused, jint fd) {
    int on;
    socklen_t sz = sizeof (on);
    int rv = getsockopt(fd, SOL_SOCKET, TCP_QUICKACK, &on, &sz);
    handleError(env, rv, "get option TCP_QUICKACK failed");
    return on != 0;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    quickAckSupported
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_quickAckSupported0
(JNIEnv *env, jobject unused) {
    return socketOptionSupported(SOL_SOCKET, TCP_QUICKACK);
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    keepAliveOptionsSupported0
 * Signature: ()Z
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_keepAliveOptionsSupported0
(JNIEnv *env, jobject unused) {
    return socketOptionSupported(SOL_TCP, TCP_KEEPIDLE) && socketOptionSupported(SOL_TCP, TCP_KEEPCNT)
            && socketOptionSupported(SOL_TCP, TCP_KEEPINTVL);
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTcpkeepAliveProbes0
 * Signature: (II)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTcpkeepAliveProbes0
(JNIEnv *env, jobject unused, jint fd, jint optval) {
    jint rv = setsockopt(fd, SOL_TCP, TCP_KEEPCNT, &optval, sizeof (optval));
    handleError(env, rv, "set option TCP_KEEPCNT failed");
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTcpKeepAliveTime0
 * Signature: (II)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTcpKeepAliveTime0
(JNIEnv *env, jobject unused, jint fd, jint optval) {
    jint rv = setsockopt(fd, SOL_TCP, TCP_KEEPIDLE, &optval, sizeof (optval));
    handleError(env, rv, "set option TCP_KEEPIDLE failed");
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    setTcpKeepAliveIntvl0
 * Signature: (II)V
 */
JNIEXPORT void JNICALL Java_jdk_net_LinuxSocketOptions_setTcpKeepAliveIntvl0
(JNIEnv *env, jobject unused, jint fd, jint optval) {
    jint rv = setsockopt(fd, SOL_TCP, TCP_KEEPINTVL, &optval, sizeof (optval));
    handleError(env, rv, "set option TCP_KEEPINTVL failed");
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getTcpkeepAliveProbes0
 * Signature: (I)I;
 */
JNIEXPORT jint JNICALL Java_jdk_net_LinuxSocketOptions_getTcpkeepAliveProbes0
(JNIEnv *env, jobject unused, jint fd) {
    jint optval, rv;
    socklen_t sz = sizeof (optval);
    rv = getsockopt(fd, SOL_TCP, TCP_KEEPCNT, &optval, &sz);
    handleError(env, rv, "get option TCP_KEEPCNT failed");
    return optval;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getTcpKeepAliveTime0
 * Signature: (I)I;
 */
JNIEXPORT jint JNICALL Java_jdk_net_LinuxSocketOptions_getTcpKeepAliveTime0
(JNIEnv *env, jobject unused, jint fd) {
    jint optval, rv;
    socklen_t sz = sizeof (optval);
    rv = getsockopt(fd, SOL_TCP, TCP_KEEPIDLE, &optval, &sz);
    handleError(env, rv, "get option TCP_KEEPIDLE failed");
    return optval;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getTcpKeepAliveIntvl0
 * Signature: (I)I;
 */
JNIEXPORT jint JNICALL Java_jdk_net_LinuxSocketOptions_getTcpKeepAliveIntvl0
(JNIEnv *env, jobject unused, jint fd) {
    jint optval, rv;
    socklen_t sz = sizeof (optval);
    rv = getsockopt(fd, SOL_TCP, TCP_KEEPINTVL, &optval, &sz);
    handleError(env, rv, "get option TCP_KEEPINTVL failed");
    return optval;
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    incomingNapiIdSupported0
 * Signature: ()Z;
 */
JNIEXPORT jboolean JNICALL Java_jdk_net_LinuxSocketOptions_incomingNapiIdSupported0
(JNIEnv *env, jobject unused) {
    return socketOptionSupported(SOL_SOCKET, SO_INCOMING_NAPI_ID);
}

/*
 * Class:     jdk_net_LinuxSocketOptions
 * Method:    getIncomingNapiId0
 * Signature: (I)I;
 */
JNIEXPORT jint JNICALL Java_jdk_net_LinuxSocketOptions_getIncomingNapiId0
(JNIEnv *env, jobject unused, jint fd) {
    jint optval, rv;
    socklen_t sz = sizeof (optval);
    rv = getsockopt(fd, SOL_SOCKET, SO_INCOMING_NAPI_ID, &optval, &sz);
    handleError(env, rv, "get option SO_INCOMING_NAPI_ID failed");
    return optval;
}
