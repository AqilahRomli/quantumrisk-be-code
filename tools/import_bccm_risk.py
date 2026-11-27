"""Load the BCCM risk register Excel into bccm_risk_table.

Each visible sheet is one paper type: a sheet whose name contains "MC BOD" is
loaded as paper_type 'MC_BOD', one containing "BOC" as 'BOC'. Other sheets
(the hidden "SC Risk_Phase 1" and "Reference") are skipped. Columns are matched
by the header in row 1, not by position. The "Remark" column has no place in the
table and is ignored. A cell holding the text "Null" (or empty) is stored as NULL.

Run from quantumrisk-backend/:
    $env:APP_ENV = 'dev'
    python -m tools.import_bccm_risk "<path to xlsx>"                    # dry run: only counts and checks
    python -m tools.import_bccm_risk "<path to xlsx>" --apply            # inserts the rows
    python -m tools.import_bccm_risk "<path to xlsx>" --apply --replace  # first deletes the rows
                                                                         # already loaded for these paper types

Everything runs in one transaction: if any row fails, nothing is inserted.
"""
import sys

import openpyxl
from psycopg2.extras import execute_values

from core.db import get_db

# Excel header -> table column
COLUMN_MAP = {
    "customer": "customer_name",
    "project_name": "project_name",
    "gm_name": "gm_name",
    "agm_name": "agm_name",
    "manager_name": "manager_name",
    "assistant_manager_name": "assistant_manager_name",
    "vertical": "vertical",
    "sfdc_id": "sfdc_id",
    "project_description": "project_description",
    "product_service_offering": "product_service_offering",
    "risk_category": "risk_category",
    "risk_desc": "risk_description",
    "risk_event": "risk_event",
    "root_cause": "root_cause",
    "risk_impact": "risk_impact",
    "likelihood": "likelihood_level",
    "likelihood_justification": "likelihood_justification",
    "impact": "impact_level",
    "impact_justification": "impact_justification",
    "risk_rating": "risk_rating",
    "key_mitigation": "key_mitigation_plan",
    "residual_risk_rating": "residual_risk_rating",
    "control_owner": "control_owner",
}
VARCHAR50 = {"vertical", "sfdc_id", "likelihood_level", "impact_level", "risk_rating", "residual_risk_rating"}
TABLE_COLUMNS = list(COLUMN_MAP.values()) + ["paper_type"]


def paper_type_of(sheet_name: str):
    name = sheet_name.upper()
    if "MC BOD" in name:
        return "MC_BOD"
    if "BOC" in name:
        return "BOC"
    return None


def clean(value):
    if value is None:
        return None
    value = str(value).strip()
    if value == "" or value.lower() == "null":
        return None
    return value


def read_rows(path: str):
    workbook = openpyxl.load_workbook(path, data_only=True, read_only=True)
    rows, problems = [], []
    for sheet in workbook.worksheets:
        paper_type = paper_type_of(sheet.title)
        if sheet.sheet_state != "visible" or paper_type is None:
            print(f"skip sheet {sheet.title!r}")
            continue

        values = list(sheet.iter_rows(values_only=True))
        header = [str(h).strip().lower() if h is not None else "" for h in values[0]]
        missing = [h for h in COLUMN_MAP if h not in header]
        if missing:
            raise SystemExit(f"sheet {sheet.title!r} is missing columns: {missing}")
        index = {h: header.index(h) for h in COLUMN_MAP}

        count = 0
        for excel_row, raw in enumerate(values[1:], start=2):
            if all(clean(c) is None for c in raw):
                continue  # blank line
            record = {col: clean(raw[index[h]]) for h, col in COLUMN_MAP.items()}
            for col in VARCHAR50:
                if record[col] and len(record[col]) > 50:
                    problems.append(f"{sheet.title} row {excel_row}: {col} longer than 50 characters")
            record["paper_type"] = paper_type
            rows.append(record)
            count += 1
        print(f"sheet {sheet.title!r} -> {paper_type}: {count} rows")
    return rows, problems


def main(path: str, apply: bool, replace: bool):
    rows, problems = read_rows(path)
    if problems:
        print("\n".join(problems))
        raise SystemExit("fix the rows above first; nothing was inserted")
    paper_types = sorted({r["paper_type"] for r in rows})

    with get_db("rw") as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                "SELECT paper_type, COUNT(*) FROM bccm_risk_table WHERE paper_type = ANY(%s) GROUP BY paper_type",
                (paper_types,),
            )
            existing = dict(cursor.fetchall())
            if existing:
                print(f"already in the table: {existing}")
                if not replace:
                    print("loading again would duplicate them; add --replace to delete them first")

            if not apply:
                print(f"dry run: {len(rows)} rows would be inserted. Add --apply to insert.")
                return
            if existing and not replace:
                raise SystemExit("stopped: rows already loaded (use --replace)")

            if replace:
                cursor.execute("DELETE FROM bccm_risk_table WHERE paper_type = ANY(%s)", (paper_types,))
                print(f"deleted {cursor.rowcount} existing rows")

            execute_values(
                cursor,
                f"INSERT INTO bccm_risk_table ({', '.join(TABLE_COLUMNS)}) VALUES %s",
                [tuple(r[c] for c in TABLE_COLUMNS) for r in rows],
            )
            conn.commit()
            print(f"inserted {len(rows)} rows")
        except BaseException:
            conn.rollback()
            raise
        finally:
            cursor.close()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    main(args[0], apply="--apply" in sys.argv, replace="--replace" in sys.argv)
