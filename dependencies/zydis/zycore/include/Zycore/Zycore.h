/***************************************************************************************************

  Zyan Core Library (Zycore-C)

  Original Author : Florian Bernd

 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.

***************************************************************************************************/

#ifndef ZYCORE_H
#define ZYCORE_H

#include <Zycore/Types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZYCORE_VERSION 0x0001000500020000ULL

#define ZYCORE_VERSION_MAJOR(version) ((version & 0xFFFF000000000000) >> 48)

#define ZYCORE_VERSION_MINOR(version) ((version & 0x0000FFFF00000000) >> 32)

#define ZYCORE_VERSION_PATCH(version) ((version & 0x00000000FFFF0000) >> 16)

#define ZYCORE_VERSION_BUILD(version) (version & 0x000000000000FFFF)

ZYCORE_EXPORT ZyanU64 ZycoreGetVersion(void);

#ifdef __cplusplus
}
#endif

#endif
