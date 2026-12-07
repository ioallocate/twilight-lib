/***************************************************************************************************

  Zyan Disassembler Library (Zydis)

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

#include <Zydis/SharedTypes.h>
#include <Zydis/Internal/DecoderData.h>

#include <Generated/InstructionEncodings.inc>

ZYAN_STATIC_ASSERT(ZYDIS_NODETYPE_REQUIRED_BITS <= 8);

#define ZYDIS_DT_HEADER(type, arg0) \
    (0x0000 | (((ZyanU8)(arg0)) << 8) | ((ZyanU8)(type)))

#define ZYDIS_DT_VALUE(value) \
    ((ZyanU16)(value))

#define ZYDIS_DT_INVALID \
    0x0000

#define ZYDIS_DT_OFFSET(offset) \
    ((ZyanU16)(offset))

#define ZYDIS_DT_SWITCH_TABLE_HEADER(opcode_table_id) \
    ZYDIS_DT_HEADER(ZYDIS_NODETYPE_SWITCH_TABLE, (opcode_table_id))

#define ZYDIS_DT_DEFINITION_HEADER(encoding_id) \
    ZYDIS_DT_HEADER(ZYDIS_NODETYPE_DEFINITION, (encoding_id))

#define ZYDIS_DT_DEFINITION(id) \
    ((ZyanU16)(id))

#include <Generated/DecoderTables.inc>

#undef ZYDIS_DT_HEADER
#undef ZYDIS_DT_VALUE
#undef ZYDIS_DT_INVALID
#undef ZYDIS_DT_OFFSET
#undef ZYDIS_DT_SWITCH_TABLE_HEADER
#undef ZYDIS_DT_DEFINITION_HEADER
#undef ZYDIS_DT_DEFINITION
