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

import android.content.res.Configuration;

import de.diamaneos.sanitizer.decode.AppImageFiles;
import de.diamaneos.sanitizer.decode.AppImagesRequest;

/**
 * The decode service's isolated resolver (AppImagesService): the image files an app's icons and splash name, read
 * from the app's APKs at paths (base, splits, shared libraries), which it opens itself, in the device's configuration.
 */
interface IAppImagesResolver {
    AppImageFiles resolve(in AppImagesRequest request, in String[] paths, in Configuration config, int densityDpi);
}
