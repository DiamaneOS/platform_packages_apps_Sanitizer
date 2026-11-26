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

package de.diamaneos.sanitizer;

import static de.diamaneos.sanitizer.HostChecks.check;

/** Queue publication and the submitting caller's input custody. */
final class QueueAdmissionChecks {
    static void run() throws Exception {
        Scheduler queue = new Scheduler();
        Decoder.Request job = new Decoder.Request(GuestLink.OP_PING, 0, 0, null, 0, 0,
                "queue", true, Long.MAX_VALUE);
        boolean fault = false;
        Scheduler.sAdmissionForTest = point -> { if (point == 0) throw new OutOfMemoryError("before the atomic commit"); };
        try { queue.offer(job); } catch (OutOfMemoryError expected) { fault = true; }
        finally { Scheduler.sAdmissionForTest = null; }
        check("queue admission: the current precommit fault fires and leaves no publication",
                fault && queue.size() == 0 && queue.queued().isEmpty(),
                "fault " + fault + ", count " + queue.size() + ", visible " + queue.queued().size());
        boolean accepted = queue.offer(job);
        check("queue admission: a successful commit publishes the actual job and its count together",
                accepted && queue.size() == 1 && queue.queued().size() == 1 && queue.queued().get(0) == job,
                "accepted " + accepted + ", count " + queue.size());
        check("queue admission: duplicate publication is refused without changing counts",
                !queue.offer(job) && queue.size() == 1, "count " + queue.size());
        check("queue admission: the committed job is claimed exactly once",
                queue.poll(x -> true) == job && queue.poll(x -> true) == null && queue.size() == 0,
                "remaining " + queue.size());

        HostChecks.FakeVm vm = new HostChecks.FakeVm();
        Decoder d = new Decoder(vm);
        byte[] file = {71, 13};
        d.reserve("queue-input", file.length);
        Decoder.Request input = new Decoder.Request(GuestLink.OP_HOOK, 0, 0, file, file.length,
                file.length, "queue-input", true, Long.MAX_VALUE).forUser(0);
        Scheduler.sAdmissionForTest = point -> { throw new OutOfMemoryError("before publication"); };
        fault = false;
        try { d.run(input); } catch (OutOfMemoryError expected) { fault = true; }
        finally { Scheduler.sAdmissionForTest = null; }
        check("queue admission: a failed initial transfer returns all charged input",
                fault && d.held() == 0, "fault " + fault + ", held " + d.held());
        d.release(input.lane, input.takeInput());
    }
}
