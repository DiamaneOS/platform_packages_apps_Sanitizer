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
import android.system.virtualmachine.VirtualMachine.LifecycleOutcome;

/** A future producer enum value supplies no terminal authority. */
final class FutureOutcomeChecks {
    static void run() {
        VmRuns runs = new VmRuns();
        int first = runs.begin();
        runs.startFailed(first, LifecycleOutcome.FUTURE_NONTERMINAL);
        check("future outcome: an added nonterminal cannot confirm a failed generation",
                !runs.confirmed(first), "confirmed " + runs.confirmed(first));
        String snapshot = runs.diagnostics(0);
        boolean refused = false;
        try { runs.begin(); } catch (IllegalStateException expected) { refused = true; }
        check("future outcome: a replacement stays gated without positive authority", refused, "refused " + refused);
        check("future outcome: diagnostics retain unknown instead of the unsupported value",
                snapshot.contains("outcome=UNKNOWN"), snapshot);
        runs = new VmRuns();
        first = runs.begin();
        runs.observe(first, LifecycleOutcome.CHILD_EXIT_OBSERVED);
        int second = runs.begin();
        runs.observe(second, LifecycleOutcome.DEFINITELY_NEVER_LAUNCHED);
        check("future outcome: both explicit positive producer values still confirm their own generation",
                runs.confirmed(first) && runs.confirmed(second), "second " + second);
    }
}
