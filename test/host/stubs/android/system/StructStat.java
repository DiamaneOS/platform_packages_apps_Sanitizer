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

package android.system;

/** Host checks only: the fields of Android's StructStat that FdChannel reads. */
public final class StructStat {
    public int st_mode;
    public long st_size;
    public long st_dev;
    public long st_ino;
    public StructTimespec st_ctim = new StructTimespec(0, 0);
    public StructTimespec st_mtim = new StructTimespec(0, 0);
}
