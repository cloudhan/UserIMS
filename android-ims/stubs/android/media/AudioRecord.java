// SPDX-License-Identifier: Apache-2.0
package android.media;

public class AudioRecord {
    public static final int STATE_UNINITIALIZED = 0;
    public static final int STATE_INITIALIZED = 1;
    public static final int READ_BLOCKING = 0;

    public static class Builder {
        public Builder() {}
        public Builder setAudioSource(int source) { return this; }
        public Builder setAudioFormat(AudioFormat format) { return this; }
        public Builder setBufferSizeInBytes(int bufferSizeInBytes) { return this; }
        public AudioRecord build() { return new AudioRecord(); }
    }

    public static int getMinBufferSize(int sampleRateInHz, int channelConfig, int audioFormat) { return 0; }
    public int getState() { return 0; }
    public int getAudioSessionId() { return 0; }
    public void startRecording() {}
    public void stop() {}
    public void release() {}
    public int read(byte[] audioData, int offsetInBytes, int sizeInBytes, int readMode) { return 0; }
}
