// SPDX-License-Identifier: Apache-2.0
package android.media;

public class AudioTrack {
    public static final int STATE_UNINITIALIZED = 0;
    public static final int STATE_INITIALIZED = 1;
    public static final int MODE_STREAM = 1;
    public static final int PERFORMANCE_MODE_LOW_LATENCY = 1;
    public static final int WRITE_BLOCKING = 0;
    public static final int ERROR = -1;

    public static class Builder {
        public Builder() {}
        public Builder setAudioAttributes(AudioAttributes attributes) { return this; }
        public Builder setAudioFormat(AudioFormat format) { return this; }
        public Builder setBufferSizeInBytes(int bufferSizeInBytes) { return this; }
        public Builder setTransferMode(int mode) { return this; }
        public Builder setPerformanceMode(int performanceMode) { return this; }
        public AudioTrack build() { return new AudioTrack(); }
    }

    public static int getMinBufferSize(int sampleRateInHz, int channelConfig, int audioFormat) { return 0; }
    public int getState() { return 0; }
    public void play() {}
    public void stop() {}
    public void release() {}
    public int write(byte[] audioData, int offsetInBytes, int sizeInBytes, int writeMode) { return 0; }
}
