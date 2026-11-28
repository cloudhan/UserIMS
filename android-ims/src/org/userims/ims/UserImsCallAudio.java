// SPDX-License-Identifier: Apache-2.0
package org.userims.ims;

import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;
import android.media.audiofx.AcousticEchoCanceler;
import android.media.audiofx.NoiseSuppressor;
import android.util.Log;
import java.io.IOException;
import java.util.Arrays;

public final class UserImsCallAudio {
    private static final String TAG = "UserIms";
    private static final int SAMPLE_RATE = 8000;
    private static final int FRAME_SAMPLES = 160;
    private static final int FRAME_BYTES = FRAME_SAMPLES * 2; // 320 bytes = 20 ms at 8 kHz PCM16

    private final DaemonClient daemonClient = DaemonClient.getInstance();
    private final Object lock = new Object();
    private volatile boolean stopped = false;
    private volatile boolean muted = false;

    private String activeCallId = "";
    private long mediaHandle = 0L;
    private AudioTrack audioTrack;
    private AudioRecord audioRecord;
    private AcousticEchoCanceler aec;
    private NoiseSuppressor ns;

    private Thread connectThread;
    private Thread downlinkThread;
    private Thread uplinkThread;

    private long downlinkFrames = 0;
    private long uplinkFrames = 0;
    private int downlinkPeak = 0;
    private int uplinkPeak = 0;

    public void start(String callId) {
        if (callId == null || callId.trim().isEmpty()) {
            return;
        }
        synchronized (lock) {
            if (stopped) {
                return;
            }
            if (!activeCallId.isEmpty()) {
                return;
            }
            activeCallId = callId.trim();
            connectThread = new Thread(() -> runAudioBridge(activeCallId), "UserImsCallAudio");
            connectThread.setDaemon(true);
            connectThread.start();
        }
    }

    public void setMuted(boolean muted) {
        this.muted = muted;
        Log.i(TAG, "callAudio setMuted=" + muted + " callId=" + activeCallId);
    }

    public void stop() {
        long handleToClose;
        AudioTrack trackToRelease;
        AudioRecord recordToRelease;
        AcousticEchoCanceler aecToRelease;
        NoiseSuppressor nsToRelease;
        String callIdCopy;
        long dlFrames;
        long ulFrames;
        int dlPeak;
        int ulPeak;

        synchronized (lock) {
            if (stopped && mediaHandle == 0L && audioTrack == null && audioRecord == null) {
                return;
            }
            stopped = true;
            handleToClose = mediaHandle;
            mediaHandle = 0L;
            trackToRelease = audioTrack;
            audioTrack = null;
            recordToRelease = audioRecord;
            audioRecord = null;
            aecToRelease = aec;
            aec = null;
            nsToRelease = ns;
            ns = null;
            callIdCopy = activeCallId;
            dlFrames = downlinkFrames;
            ulFrames = uplinkFrames;
            dlPeak = downlinkPeak;
            ulPeak = uplinkPeak;
        }

        if (handleToClose > 0L) {
            daemonClient.closeCallMedia(handleToClose);
        }
        if (recordToRelease != null) {
            try {
                recordToRelease.stop();
            } catch (Throwable ignored) {}
            try {
                recordToRelease.release();
            } catch (Throwable ignored) {}
        }
        if (aecToRelease != null) {
            try {
                aecToRelease.release();
            } catch (Throwable ignored) {}
        }
        if (nsToRelease != null) {
            try {
                nsToRelease.release();
            } catch (Throwable ignored) {}
        }
        if (trackToRelease != null) {
            try {
                trackToRelease.stop();
            } catch (Throwable ignored) {}
            try {
                trackToRelease.release();
            } catch (Throwable ignored) {}
        }
        Log.i(TAG, "callAudio stopped callId=" + callIdCopy
                + " downlinkFrames=" + dlFrames + " downlinkPeak=" + dlPeak
                + " uplinkFrames=" + ulFrames + " uplinkPeak=" + ulPeak);
    }

    private void runAudioBridge(String callId) {
        try {
            DaemonClient.MediaHandle mh = daemonClient.openCallMedia(callId);
            if (!mh.ok || mh.handle <= 0L) {
                throw new IOException("openCallMedia failed: " + mh.error);
            }
            synchronized (lock) {
                if (stopped) {
                    daemonClient.closeCallMedia(mh.handle);
                    return;
                }
                mediaHandle = mh.handle;
            }
            Log.i(TAG, "callAudio JNI media handle opened handle=" + mh.handle + " codec=" + mh.codec + " callId=" + callId);

            AudioTrack track = createAudioTrack();
            if (track == null || track.getState() != AudioTrack.STATE_INITIALIZED) {
                if (track != null) {
                    track.release();
                }
                throw new IllegalStateException("AudioTrack failed to initialize");
            }
            track.play();

            AudioRecord record = createAudioRecord();
            AcousticEchoCanceler localAec = null;
            NoiseSuppressor localNs = null;
            if (record != null && record.getState() == AudioRecord.STATE_INITIALIZED) {
                try {
                    int sessionId = record.getAudioSessionId();
                    if (AcousticEchoCanceler.isAvailable()) {
                        localAec = AcousticEchoCanceler.create(sessionId);
                        if (localAec != null) {
                            localAec.setEnabled(true);
                        }
                    }
                    if (NoiseSuppressor.isAvailable()) {
                        localNs = NoiseSuppressor.create(sessionId);
                        if (localNs != null) {
                            localNs.setEnabled(true);
                        }
                    }
                } catch (Throwable fxErr) {
                    Log.w(TAG, "callAudio AEC/NS setup warning: " + fxErr.getMessage());
                }
                try {
                    record.startRecording();
                    Log.i(TAG, "callAudio AudioTrack + AudioRecord started callId=" + callId
                            + " aec=" + (localAec != null) + " ns=" + (localNs != null));
                } catch (Throwable recErr) {
                    Log.e(TAG, "callAudio AudioRecord.startRecording failed (downlink remains active): " + recErr.getMessage());
                    try {
                        record.release();
                    } catch (Throwable ignored) {}
                    record = null;
                }
            } else {
                if (record != null) {
                    try {
                        record.release();
                    } catch (Throwable ignored) {}
                    record = null;
                }
                Log.e(TAG, "callAudio AudioRecord unavailable/uninitialized; continuing with downlink playback only");
            }

            synchronized (lock) {
                if (stopped) {
                    if (record != null) {
                        try { record.stop(); } catch (Throwable ignored) {}
                        try { record.release(); } catch (Throwable ignored) {}
                    }
                    if (localAec != null) { try { localAec.release(); } catch (Throwable ignored) {} }
                    if (localNs != null) { try { localNs.release(); } catch (Throwable ignored) {} }
                    try { track.stop(); } catch (Throwable ignored) {}
                    try { track.release(); } catch (Throwable ignored) {}
                    return;
                }
                audioTrack = track;
                audioRecord = record;
                aec = localAec;
                ns = localNs;
            }

            final long handle = mh.handle;
            final AudioTrack playTrack = track;
            downlinkThread = new Thread(() -> runDownlink(handle, playTrack, callId), "UserImsAudioDownlink");
            downlinkThread.setDaemon(true);
            downlinkThread.start();

            if (record != null) {
                final AudioRecord rec = record;
                uplinkThread = new Thread(() -> runUplink(handle, rec, callId), "UserImsAudioUplink");
                uplinkThread.setDaemon(true);
                uplinkThread.start();
            }
        } catch (Throwable t) {
            if (!stopped) {
                Log.w(TAG, "callAudio bridge failed callId=" + callId + ": " + t.getMessage());
            }
            stop();
        }
    }

    private void runDownlink(long handle, AudioTrack track, String callId) {
        byte[] buf = new byte[FRAME_BYTES];
        try {
            while (!stopped) {
                int n = daemonClient.readCallPcm(handle, buf, buf.length);
                if (n <= 0) {
                    break;
                }
                int written = track.write(buf, 0, n, AudioTrack.WRITE_BLOCKING);
                if (written < 0) {
                    Log.w(TAG, "callAudio AudioTrack.write returned " + written);
                    break;
                }
                int peak = computePeakPcm16(buf, n);
                long count = ++downlinkFrames;
                if (peak > downlinkPeak) {
                    downlinkPeak = peak;
                }
                if (count == 1 || count == 50 || count == 150) {
                    Log.i(TAG, "callAudio downlink progress callId=" + callId
                            + " frames=" + count + " framePeak=" + peak + " maxPeak=" + downlinkPeak);
                }
            }
        } catch (Throwable t) {
            if (!stopped) {
                Log.w(TAG, "callAudio downlink stopped: " + t.getMessage());
            }
        } finally {
            stop();
        }
    }

    private void runUplink(long handle, AudioRecord record, String callId) {
        byte[] buf = new byte[FRAME_BYTES];
        try {
            while (!stopped) {
                int filled = 0;
                while (filled < FRAME_BYTES && !stopped) {
                    int r = record.read(buf, filled, FRAME_BYTES - filled, AudioRecord.READ_BLOCKING);
                    if (r < 0) {
                        throw new IOException("AudioRecord.read returned " + r);
                    }
                    if (r == 0) {
                        break;
                    }
                    filled += r;
                }
                if (stopped || filled < FRAME_BYTES) {
                    break;
                }
                if (muted) {
                    Arrays.fill(buf, (byte) 0);
                }
                int rc = daemonClient.writeCallPcm(handle, buf, FRAME_BYTES);
                if (rc < 0) {
                    break;
                }
                int peak = computePeakPcm16(buf, FRAME_BYTES);
                long count = ++uplinkFrames;
                if (peak > uplinkPeak) {
                    uplinkPeak = peak;
                }
                if (count == 1 || count == 50 || count == 150) {
                    Log.i(TAG, "callAudio uplink progress callId=" + callId
                            + " frames=" + count + " framePeak=" + peak + " maxPeak=" + uplinkPeak + " muted=" + muted);
                }
            }
        } catch (Throwable t) {
            if (!stopped) {
                Log.w(TAG, "callAudio uplink stopped: " + t.getMessage());
            }
        } finally {
            stop();
        }
    }

    private static AudioTrack createAudioTrack() {
        int minBuf = AudioTrack.getMinBufferSize(
                SAMPLE_RATE, AudioFormat.CHANNEL_OUT_MONO, AudioFormat.ENCODING_PCM_16BIT);
        int bufSize = Math.max(minBuf, FRAME_BYTES * 4);
        if (bufSize < FRAME_BYTES * 2) {
            bufSize = FRAME_BYTES * 4;
        }
        return new AudioTrack.Builder()
                .setAudioAttributes(new AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_VOICE_COMMUNICATION)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build())
                .setAudioFormat(new AudioFormat.Builder()
                        .setSampleRate(SAMPLE_RATE)
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                        .build())
                .setBufferSizeInBytes(bufSize)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                .build();
    }

    private static AudioRecord createAudioRecord() {
        try {
            int minBuf = AudioRecord.getMinBufferSize(
                    SAMPLE_RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
            int bufSize = Math.max(minBuf, FRAME_BYTES * 4);
            if (bufSize < FRAME_BYTES * 2) {
                bufSize = FRAME_BYTES * 4;
            }
            return new AudioRecord.Builder()
                    .setAudioSource(MediaRecorder.AudioSource.VOICE_COMMUNICATION)
                    .setAudioFormat(new AudioFormat.Builder()
                            .setSampleRate(SAMPLE_RATE)
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setChannelMask(AudioFormat.CHANNEL_IN_MONO)
                            .build())
                    .setBufferSizeInBytes(bufSize)
                    .build();
        } catch (Throwable t) {
            Log.e(TAG, "callAudio AudioRecord.Builder threw: " + t.getMessage());
            return null;
        }
    }

    private static int computePeakPcm16(byte[] buf, int len) {
        int peak = 0;
        for (int i = 0; i + 1 < len; i += 2) {
            short sample = (short) ((buf[i] & 0xff) | ((buf[i + 1] & 0xff) << 8));
            int abs = sample == Short.MIN_VALUE ? 32768 : Math.abs(sample);
            if (abs > peak) {
                peak = abs;
            }
        }
        return peak;
    }
}
