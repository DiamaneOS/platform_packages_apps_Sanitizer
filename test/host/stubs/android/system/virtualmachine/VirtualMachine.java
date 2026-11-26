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

package android.system.virtualmachine;

/** Host checks only: stop faults and close swallowing exceptions as the platform adapter does. */
public class VirtualMachine {
    public interface Action { void run() throws Exception; }
    public volatile Action stopAction = () -> {};
    public volatile int stops;
    public volatile int closes;
    public void stop() throws Exception { stops++; stopAction.run(); }
    public void close() {
        closes++;
        try { stop(); } catch (Exception ignored) { }
    }
    public void run() throws Exception { throw new UnsupportedOperationException(); }
    public void setCallback(java.util.concurrent.Executor executor, VirtualMachineCallback callback) {}
    public android.os.ParcelFileDescriptor connectVsock(int port) throws Exception {
        throw new UnsupportedOperationException();
    }
}
