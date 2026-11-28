// SPDX-License-Identifier: Apache-2.0
package org.json;

public class JSONObject {
    public JSONObject() {}
    public JSONObject(String json) throws JSONException {}

    public String optString(String name) { return ""; }
    public String optString(String name, String fallback) { return fallback; }
    public boolean optBoolean(String name) { return false; }
    public boolean optBoolean(String name, boolean fallback) { return fallback; }
    public int optInt(String name) { return 0; }
    public int optInt(String name, int fallback) { return fallback; }
    public long optLong(String name) { return 0L; }
    public JSONObject optJSONObject(String name) { return null; }

    public JSONObject put(String name, boolean value) throws JSONException { return this; }
    public JSONObject put(String name, int value) throws JSONException { return this; }
    public JSONObject put(String name, Object value) throws JSONException { return this; }

    @Override
    public String toString() { return "{}"; }
}
