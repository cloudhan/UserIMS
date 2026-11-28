// SPDX-License-Identifier: Apache-2.0
package android.net;

public class ConnectivityManager {
    public static class NetworkCallback {
        public void onAvailable(Network network) {}
        public void onLost(Network network) {}
    }

    public Network getActiveNetwork() {
        return null;
    }

    public void registerDefaultNetworkCallback(NetworkCallback networkCallback) {}
    public void unregisterNetworkCallback(NetworkCallback networkCallback) {}
}
