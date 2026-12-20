try:
	import gnureadline as readline
except ImportError:
	import readline

def get_shell_history(last,unique):
	'''return the last x number of {,unique} shell history'''
	hist_len = max(0, readline.get_current_history_length()-1)
	if last > hist_len:
		last = hist_len
	returnable_hist_items = []
	seen = set()
	cursor = hist_len
	while len(returnable_hist_items) < last and cursor >= 1:
		analyze_this = readline.get_history_item(cursor)
		if unique:
			if analyze_this not in seen:
				seen.add(analyze_this)
				returnable_hist_items.append(analyze_this)
		else:
			returnable_hist_items.append(analyze_this)
		cursor = cursor - 1
	return returnable_hist_items
