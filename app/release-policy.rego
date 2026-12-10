package main

import rego.v1

deny contains "Scanner coverage is incomplete" if {
    count(input.scanner_statuses) == 0
}
deny contains "Scanner coverage is incomplete" if {
    some tool
    input.scanner_statuses[tool] != "complete"
}
deny contains "New scanner error observations require review" if {
    input.new_error_observations > 0
}
warn contains "Human review remains required" if {
    input.human_review_required == true
}
