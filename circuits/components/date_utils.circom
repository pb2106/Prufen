pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/comparators.circom";
include "../node_modules/circomlib/circuits/bitify.circom";

/*
 * IsLeapYear
 *
 * Determines whether a 12-bit year (e.g. 1900..2100) is a Gregorian leap year:
 *   (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
 */
template IsLeapYear() {
    signal input year;
    signal output isLeap;

    // Range-check year to 12 bits [0, 4095]
    component yBits = Num2Bits(12);
    yBits.in <== year;

    // year = 4 * q4 + r4, 0 <= r4 < 4
    signal q4 <-- year \ 4;
    signal r4 <-- year % 4;
    year === 4 * q4 + r4;
    component q4Bits = Num2Bits(10);
    q4Bits.in <== q4;
    component r4Bits = Num2Bits(2);
    r4Bits.in <== r4;
    component isDiv4 = IsZero();
    isDiv4.in <== r4;

    // year = 100 * q100 + r100, 0 <= r100 < 100
    signal q100 <-- year \ 100;
    signal r100 <-- year % 100;
    year === 100 * q100 + r100;
    component q100Bits = Num2Bits(6);
    q100Bits.in <== q100;
    component r100Bits = Num2Bits(7);
    r100Bits.in <== r100;
    component r100Lt = LessThan(7);
    r100Lt.in[0] <== r100;
    r100Lt.in[1] <== 100;
    r100Lt.out === 1;
    component isDiv100 = IsZero();
    isDiv100.in <== r100;

    // year = 400 * q400 + r400, 0 <= r400 < 400
    signal q400 <-- year \ 400;
    signal r400 <-- year % 400;
    year === 400 * q400 + r400;
    component q400Bits = Num2Bits(4);
    q400Bits.in <== q400;
    component r400Bits = Num2Bits(9);
    r400Bits.in <== r400;
    component r400Lt = LessThan(9);
    r400Lt.in[0] <== r400;
    r400Lt.in[1] <== 400;
    r400Lt.out === 1;
    component isDiv400 = IsZero();
    isDiv400.in <== r400;

    // div4 && !div100 and div400 are mutually exclusive
    signal div4Not100 <== isDiv4.out * (1 - isDiv100.out);
    isLeap <== div4Not100 + isDiv400.out;
}

/*
 * ValidDate(minYear, maxYear)
 *
 * Enforces:
 *   - minYear <= year <= maxYear
 *   - 1 <= month <= 12
 *   - 1 <= day <= DaysInMonth(year, month) (including leap-year Feb 29)
 */
template ValidDate(minYear, maxYear) {
    signal input year;
    signal input month;
    signal input day;

    // Bit-width range checks to prevent field overflow in comparators
    component yBits = Num2Bits(12);
    yBits.in <== year;
    component mBits = Num2Bits(4);
    mBits.in <== month;
    component dBits = Num2Bits(5);
    dBits.in <== day;

    // Year bounds
    component yMin = GreaterEqThan(12);
    yMin.in[0] <== year;
    yMin.in[1] <== minYear;
    yMin.out === 1;

    component yMax = LessEqThan(12);
    yMax.in[0] <== year;
    yMax.in[1] <== maxYear;
    yMax.out === 1;

    // Month bounds: 1 <= month <= 12
    component mMin = GreaterEqThan(4);
    mMin.in[0] <== month;
    mMin.in[1] <== 1;
    mMin.out === 1;

    component mMax = LessEqThan(4);
    mMax.in[0] <== month;
    mMax.in[1] <== 12;
    mMax.out === 1;

    // Day lower bound: day >= 1
    component dMin = GreaterEqThan(5);
    dMin.in[0] <== day;
    dMin.in[1] <== 1;
    dMin.out === 1;

    // Determine maxDays for (year, month)
    component isFeb = IsEqual();
    isFeb.in[0] <== month;
    isFeb.in[1] <== 2;

    component isApr = IsEqual(); isApr.in[0] <== month; isApr.in[1] <== 4;
    component isJun = IsEqual(); isJun.in[0] <== month; isJun.in[1] <== 6;
    component isSep = IsEqual(); isSep.in[0] <== month; isSep.in[1] <== 9;
    component isNov = IsEqual(); isNov.in[0] <== month; isNov.in[1] <== 11;

    signal is30 <== isApr.out + isJun.out + isSep.out + isNov.out;

    component leap = IsLeapYear();
    leap.year <== year;

    signal febDays <== 28 + leap.isLeap;
    signal nonFebDays <== 31 - is30;
    signal maxDays <== isFeb.out * (febDays - nonFebDays) + nonFebDays;

    // Day upper bound: day <= maxDays
    component dMax = LessEqThan(5);
    dMax.in[0] <== day;
    dMax.in[1] <== maxDays;
    dMax.out === 1;
}
