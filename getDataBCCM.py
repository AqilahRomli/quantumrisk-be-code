import json

from fastapi.concurrency import run_in_threadpool

from instruction import bccm_instruction
from helper.searchQuery import run_search_query, get_search_db

# bccm_risk_table names some columns differently from sc_risk_table. The rows
# are sent with the SC names so the frontend shows them with the SC table
# layout, rating icons and exports. Columns not listed keep their own name.
BCCM_TO_SC_FIELDS = {
    "customer_name": "customer",
    "risk_description": "risk_desc",
    "likelihood_level": "likelihood",
    "impact_level": "impact",
    "key_mitigation_plan": "key_mitigation",
}

# Value saved in history_table.stakeholder for these rows (services/Historypage.py reads it back)
BCCM_STAKEHOLDER = "BCCM"


def to_sc_fields(row: dict) -> dict:
    result = {BCCM_TO_SC_FIELDS.get(key, key): value for key, value in row.items()}
    result["stakeholder"] = BCCM_STAKEHOLDER
    return result


# ########################################################################
# Parameter: question, Response: commercial (BCCM) risks
# Function: search bccm_risk_table for every risk related to the question.
#           Unlike PM / SC there is no default of 5: all matching rows are
#           returned (up to DB_SEARCH_MAX_ROWS).
# ########################################################################
def _query_bccm_database(question):
    db_read = get_search_db("bccm_risk_table")

    result = bccm_instruction(question, db_read)
    bccm_query = result["raw_sql"]
    keywords = result["keywords"]

    if bccm_query:
        # Check the generated query, then execute it and fetch data
        output_list, message = run_search_query(bccm_query, "bccm_risk_table")

        response = {
            "data": [to_sc_fields(row) for row in output_list],
            "keywords": keywords,
        }
        if message:
            response["message"] = message

        return json.dumps(response, indent=4, default=str)

    print("No SQL query was generated.")
    return json.dumps({
        "success": False,
        "message": "Unable to generate SQL query",
        "status": 500
    }, indent=4)


# The AI call and the database query are blocking, so they run in a worker
# thread. The server stays free to answer other requests while this waits.
async def query_bccm_database(question):
    return await run_in_threadpool(_query_bccm_database, question)
