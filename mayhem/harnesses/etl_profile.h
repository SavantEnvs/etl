// ETL profile for the Mayhem fuzz harnesses (found by ETL's platform.h via __has_include).
// Errors throw etl::exception so the harnesses can catch contract violations ETL itself reports;
// index/push/pop checks stay on so out-of-contract use is reported, not silently UB.
#ifndef ETL_PROFILE_H_INCLUDED
#define ETL_PROFILE_H_INCLUDED
#define ETL_THROW_EXCEPTIONS
#define ETL_VERBOSE_ERRORS
#define ETL_CHECK_PUSH_POP
#define ETL_CHECK_INDEX_OPERATOR
#define ETL_USE_STD_EXCEPTION
#endif
