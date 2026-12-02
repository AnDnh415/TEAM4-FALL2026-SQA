# Final Report

## Tasks Accomplished

We completed all tasks within the requirements of this project, including:
- Creating a fuzz.py file which automatically fuzzes 10 methods from parser.py, scanner.py, and graphtaint.py (work split between both teammates).
- Integrated forensics by modifying 10 methods in files parser.py and scanner.py.
    - Methods include:
        - parser.checkIfWeirdYAML
        - parser.checkIfValidK8SYaml
        - parser.checkParseError
        - parser.loadMultiYAML
        - parser.getSingleDict4MultiDocs
        - scanner.scanForSecrets
        - scanner.scanForOverPrivileges
        - scanner.scanSingleManifest
        - scanner.runScanner
        - scanner.scanForHTTP
- Integrating continuous integration with GitHub actions.

## Implementation Identification

Our implementations can be found in the following files:
- Fuzzing:
    - fuzz.py
- Forensics:
    - forensics_logger.py
    - parser.py
    - scanner.py
- Continuous Integration: 
    - sqa.yml

## Replicate Work

- To view our fuzzing results, run: 
    ```
    python fuzz.py
    ```
    This will generate a report in ```fuzz_report.txt```.


- To view our forensics log, run:
    ```
    python -c "import scanner; scanner.runScanner('TEST_ARTIFACTS')"
    ```
    This will generate a report in ```forensics.log```

## What We Learned

In this project, we learned much about fuzzing and implementing methods that would reveal useful information about possible risks in python methods. We had to brainstorm what could possibly crash a method and test different fuzzing techniques to confirm faults in the method's structure. We also learned much about logging forensics, and how doing so gives the developer of a program a better understanding of what is going on within running methods.
