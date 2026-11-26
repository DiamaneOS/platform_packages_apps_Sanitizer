/*
 * Copyright (C) 2026 DiamaneOS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package android.content;

/** Host checks only: GuestVm construction, with platform start operations unavailable. */
public class Context {
    public Context createDeviceProtectedStorageContext() { return this; }
    public java.io.File getFilesDir() { throw new UnsupportedOperationException(); }
    public java.io.File getDataDir() { throw new UnsupportedOperationException(); }
    public <T> T getSystemService(Class<T> type) { throw new UnsupportedOperationException(); }
}
