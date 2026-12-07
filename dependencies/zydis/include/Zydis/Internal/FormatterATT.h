/***************************************************************************************************

  Zyan Disassembler Library (Zydis)

  Original Author : Florian Bernd, Joel Hoener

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

#ifndef ZYDIS_FORMATTER_ATT_H
#define ZYDIS_FORMATTER_ATT_H

#include <Zydis/Formatter.h>
#include <Zydis/Internal/FormatterBase.h>
#include <Zydis/Internal/String.h>

#ifdef __cplusplus
extern "C" {
#endif

ZyanStatus ZydisFormatterATTFormatInstruction(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

ZyanStatus ZydisFormatterATTFormatOperandREG(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

ZyanStatus ZydisFormatterATTFormatOperandMEM(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

ZyanStatus ZydisFormatterATTPrintMnemonic(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

ZyanStatus ZydisFormatterATTPrintRegister(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context, ZydisRegister reg);

ZyanStatus ZydisFormatterATTPrintDISP(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

ZyanStatus ZydisFormatterATTPrintIMM(const ZydisFormatter* formatter,
    ZydisFormatterBuffer* buffer, ZydisFormatterContext* context);

static const ZydisFormatter FORMATTER_ATT =
{
     ZYDIS_FORMATTER_STYLE_ATT,
     ZYAN_FALSE,
     ZYAN_FALSE,
     ZYAN_TRUE,
     ZYAN_FALSE,
     ZYAN_FALSE,
     ZYAN_FALSE,
     ZYAN_FALSE,
     ZYDIS_NUMERIC_BASE_HEX,
     ZYDIS_SIGNEDNESS_SIGNED,
     ZYDIS_PADDING_AUTO,
     2,
     ZYDIS_NUMERIC_BASE_HEX,
     ZYDIS_SIGNEDNESS_SIGNED,
     2,
     ZYDIS_NUMERIC_BASE_HEX,
     ZYDIS_SIGNEDNESS_AUTO,
     2,
     ZYDIS_LETTER_CASE_DEFAULT,
     ZYDIS_LETTER_CASE_DEFAULT,
     ZYDIS_LETTER_CASE_DEFAULT,
     ZYDIS_LETTER_CASE_DEFAULT,
     ZYDIS_LETTER_CASE_DEFAULT,
     ZYAN_TRUE,
     ZYAN_FALSE,
    {
        {
            {
                 ZYAN_NULL,
                 ZYAN_DEFINE_STRING_VIEW(""),
                 { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            },
            {
                 ZYAN_NULL,
                 ZYAN_DEFINE_STRING_VIEW(""),
                 { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            }
        },
        {
            {
                 &FORMATTER_ATT.number_format[
                                     ZYDIS_NUMERIC_BASE_HEX][0].string_data,
                 ZYAN_DEFINE_STRING_VIEW("0x"),
                 { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            },
            {
                 ZYAN_NULL,
                 ZYAN_DEFINE_STRING_VIEW(""),
                 { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
            }
        }
    },
     ZYAN_TRUE,
     ZYAN_TRUE,
     ZYAN_NULL,
     ZYAN_NULL,
     &ZydisFormatterATTFormatInstruction,
     ZYAN_NULL,
     ZYAN_NULL,
     &ZydisFormatterATTFormatOperandREG,
     &ZydisFormatterATTFormatOperandMEM,
     &ZydisFormatterBaseFormatOperandPTR,
     &ZydisFormatterBaseFormatOperandIMM,
     &ZydisFormatterATTPrintMnemonic,
     &ZydisFormatterATTPrintRegister,
     &ZydisFormatterBasePrintAddressABS,
     &ZydisFormatterBasePrintAddressREL,
     &ZydisFormatterATTPrintDISP,
     &ZydisFormatterATTPrintIMM,
     ZYAN_NULL,
     &ZydisFormatterBasePrintSegment,
     &ZydisFormatterBasePrintPrefixes,
     &ZydisFormatterBasePrintDecorator
};

#ifdef __cplusplus
}
#endif

#endif
