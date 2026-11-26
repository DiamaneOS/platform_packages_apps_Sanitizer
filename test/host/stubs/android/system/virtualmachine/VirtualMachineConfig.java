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

/** Host checks only: start configuration is compiled but never used. */
public class VirtualMachineConfig {
    public static final int DEBUG_LEVEL_NONE = 0;
    public static final int CPU_TOPOLOGY_ONE_CPU = 0;
    public static class Builder {
        public Builder(android.content.Context context) {}
        public Builder setProtectedVm(boolean value) { return this; }
        public Builder setDebugLevel(int value) { return this; }
        public Builder setMemoryBytes(long value) { return this; }
        public Builder setCpuTopology(int value) { return this; }
        public VirtualMachineConfig build() { return new VirtualMachineConfig(); }
    }
}
