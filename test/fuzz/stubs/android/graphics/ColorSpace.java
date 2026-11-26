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

package android.graphics;

/** Host stub, so that DecodeChecks compiles off the device. */
public abstract class ColorSpace {
    public enum Named { SRGB, DISPLAY_P3, ADOBE_RGB, PRO_PHOTO_RGB, BT2020, BT2020_HLG, BT2020_PQ, LINEAR_SRGB }

    public static ColorSpace get(Named name) {
        throw new UnsupportedOperationException("host stub");
    }

    public static ColorSpace match(float[] xyz, Rgb.TransferParameters transfer) {
        throw new UnsupportedOperationException("host stub");
    }

    public static final class Rgb extends ColorSpace {
        public Rgb(String name, float[] xyz, TransferParameters transfer) {
            throw new UnsupportedOperationException("host stub");
        }

        public static final class TransferParameters {
            public TransferParameters(double a, double b, double c, double d, double e, double f, double g) {
                throw new UnsupportedOperationException("host stub");
            }
        }
    }
}
